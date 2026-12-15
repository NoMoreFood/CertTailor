using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.DirectoryServices.ActiveDirectory;
using System.DirectoryServices.Protocols;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Principal;
using SearchOption = System.DirectoryServices.Protocols.SearchOption;

namespace CertTailor
{
    internal sealed class DirectoryLookup
    {
        // Managed service accounts also derive from computer. Exclude disabled and interdomain trust accounts.
        private const string EligibleAccount =
            "(|(&(objectCategory=person)(objectClass=user)(sAMAccountType=805306368))" +
            "(&(objectClass=computer)(sAMAccountType=805306369)))" +
            "(!(userAccountControl:1.2.840.113556.1.4.803:=2))";

        internal readonly bool UseGlobalCatalog;
        private readonly ConcurrentDictionary<string, bool> catalogAttributes =
            new ConcurrentDictionary<string, bool>(StringComparer.OrdinalIgnoreCase);

        internal DirectoryLookup(bool useGlobalCatalog) => UseGlobalCatalog = useGlobalCatalog;

        private static string CatalogServer(string forest)
        {
            var context = forest == null ? new DirectoryContext(DirectoryContextType.Forest) :
                new DirectoryContext(DirectoryContextType.Forest, forest);
            using (var catalog = GlobalCatalog.FindOne(context))
                return catalog.Name;
        }

        private LdapConnection OpenForest() => UseGlobalCatalog ? Connect(CatalogServer(null), true) : Connect(null);

        private static LdapConnection Connect(string domain, bool catalog = false)
        {
            var connection = new LdapConnection(new LdapDirectoryIdentifier(domain, catalog ? 3268 : 389,
                catalog, false));
            connection.AuthType = AuthType.Negotiate;
            connection.Timeout = TimeSpan.FromSeconds(10);
            connection.SessionOptions.ProtocolVersion = 3;
            connection.SessionOptions.AutoReconnect = false; // Directory revisions belong to a single replica.
            connection.SessionOptions.Signing = true;
            connection.SessionOptions.Sealing = true;
            connection.SessionOptions.ReferralChasing = ReferralChasingOptions.None;
            return connection;
        }

        private static SearchResultEntry FindOne(LdapConnection connection, string root, string filter,
            SearchScope scope, params string[] attributes)
        {
            var search = new SearchRequest(root, filter, scope, attributes) { SizeLimit = 2 };
            var response = (SearchResponse)connection.SendRequest(search);
            return RequireOne(response.Entries);
        }

        private static SearchResultAttributeCollection RootDse(LdapConnection connection, params string[] attributes) =>
            FindOne(connection, "", "(objectClass=*)", SearchScope.Base, attributes).Attributes;

        private static IEnumerable<SearchResultEntry> PagedEntries(LdapConnection connection, SearchRequest search,
            int pageSize = 256)
        {
            // Request another page only while the caller still needs entries.
            var page = new PageResultRequestControl(pageSize);
            search.Controls.Add(page);
            do
            {
                var response = (SearchResponse)connection.SendRequest(search);
                foreach (SearchResultEntry entry in response.Entries)
                    yield return entry;
                page.Cookie = response.Controls.OfType<PageResultResponseControl>().Single().Cookie;
            } while (page.Cookie.Length != 0);
        }

        private static SearchResultEntry RequireOne(SearchResultEntryCollection entries)
        {
            if (entries.Count != 1)
                throw new InvalidDataException("The directory lookup must match exactly one object.");
            return entries[0];
        }

        // The LDAP indexer returns a string when binary data happens to be valid UTF-8.
        private static byte[] BinaryValue(SearchResultEntry entry, string name) =>
            (byte[])entry.Attributes[name]?.GetValues(typeof(byte[]))[0];

        private static string EscapeSid(SecurityIdentifier sid)
        {
            var bytes = new byte[sid.BinaryLength];
            sid.GetBinaryForm(bytes, 0);
            return "\\" + BitConverter.ToString(bytes).Replace("-", "\\");
        }

        // Preserve the DN syntax for AD's in-chain matcher and escape only LDAP filter metacharacters.
        private static string EscapeText(string text) => text.Replace("\\", "\\5c").Replace("*", "\\2a")
            .Replace("(", "\\28").Replace(")", "\\29").Replace("\0", "\\00");

        private static string TemplateContainer(LdapConnection ldap)
        {
            var root = RootDse(ldap, "configurationNamingContext");
            return "CN=Certificate Templates,CN=Public Key Services,CN=Services," +
                root["configurationNamingContext"][0];
        }

        private SearchResultEntry FindTemplate(LdapConnection ldap, string container, string id,
            params string[] attributes) => WithTemplate(ldap, container, id, attributes, (connection, entry) => entry);

        private T WithTemplate<T>(LdapConnection ldap, string container, string id, string[] attributes,
            Func<LdapConnection, SearchResultEntry, T> read, bool verifyAttributes = false)
        {
            string escaped = EscapeText(id);
            string filter = $"(&(objectClass=pKICertificateTemplate)(|(cn={escaped})" +
                $"(msPKI-Cert-Template-OID={escaped})))";
            string[] requested = verifyAttributes ? WithVersion(attributes) : attributes;
            var query = new SearchRequest(container, filter, SearchScope.OneLevel, requested) { SizeLimit = 2 };
            var entries = ((SearchResponse)ldap.SendRequest(query)).Entries;
            if (!UseGlobalCatalog || entries.Count > 1)
                return read(ldap, RequireOne(entries));

            // A catalog can omit the template OID from both the search filter and the returned attributes.
            string server = ((LdapDirectoryIdentifier)ldap.Directory).Servers[0];
            if (entries.Count == 1 && attributes.All(entries[0].Attributes.Contains) &&
                (!verifyAttributes || CatalogCanSupply(server, attributes)))
                return read(ldap, entries[0]);
            using (var full = Connect(server))
                return read(full, FindOne(full, container, filter, SearchScope.OneLevel, requested));
        }

        internal Dictionary<string, byte[][]> TemplateValues(string id, string[] attributes)
        {
            using (var ldap = OpenForest())
                return WithTemplate(ldap, TemplateContainer(ldap), id, attributes,
                    (connection, entry) => ReadValues(connection, entry, attributes), true);
        }

        internal (string Name, string Oid, TimeSpan? Lifetime) ReadTemplate(string id)
        {
            // The template stores its maximum lifetime as a negative, little-endian count of 100 ns intervals.
            using (var ldap = OpenForest())
            {
                const string period = "pKIExpirationPeriod";
                const string oid = "msPKI-Cert-Template-OID";
                var entry = FindTemplate(ldap, TemplateContainer(ldap), id, "cn", oid, period);
                var bytes = BinaryValue(entry, period);
                long ticks = bytes?.Length == 8 ? BitConverter.ToInt64(bytes, 0) : 0;
                var lifetime = ticks < 0 && ticks != long.MinValue ? TimeSpan.FromTicks(-ticks) : (TimeSpan?)null;
                return ((string)entry.Attributes["cn"][0], (string)entry.Attributes[oid]?[0], lifetime);
            }
        }

        internal string[] ListTemplates()
        {
            // Page the forest template catalog only when an administrator opens the directory picker.
            using (var ldap = OpenForest())
            {
                var query = new SearchRequest(TemplateContainer(ldap), "(objectClass=pKICertificateTemplate)",
                    SearchScope.OneLevel, "cn");
                return PagedEntries(ldap, query).Select(e => (string)e.Attributes["cn"][0])
                    .OrderBy(name => name, RuleFile.Names).ToArray();
            }
        }

        internal Dictionary<string, T> IndexTemplates<T>(Dictionary<string, T> configured)
        {
            if (configured.Count == 0)
                return configured;

            // Index both forms of the CA database's CertificateTemplate column against the forest's template objects.
            var index = new Dictionary<string, T>(StringComparer.OrdinalIgnoreCase);
            using (var ldap = OpenForest())
            {
                string templates = TemplateContainer(ldap);
                const string oidAttribute = "msPKI-Cert-Template-OID";
                foreach (var pair in configured)
                {
                    try
                    {
                        var entry = FindTemplate(ldap, templates, pair.Key, "cn", oidAttribute);
                        string name = (string)entry.Attributes["cn"][0];
                        string oid = (string)entry.Attributes[oidAttribute]?[0];
                        if (index.ContainsKey(name))
                            throw new InvalidDataException($"Template '{name}' has assignments under both its " +
                                "common name and OID.");
                        index.Add(name, pair.Value);
                        if (oid != null && !RuleFile.Names.Equals(oid, name))
                            index.Add(oid, pair.Value);
                    }
                    catch (Exception error)
                    {
                        throw new InvalidDataException($"Cannot index certificate template '{pair.Key}'. " +
                            error.Message, error);
                    }
                }
            }
            return index;
        }

        internal sealed class DirectoryUser
        {
            internal readonly string Server;
            internal readonly SecurityIdentifier Sid;
            internal readonly string Domain;
            private readonly string label;

            internal DirectoryUser(string server, string domain, SecurityIdentifier sid, string account)
            {
                Server = server;
                Domain = domain;
                Sid = sid;
                label = account;
            }

            internal string AccountName => Sid.Translate(typeof(NTAccount)).Value;

            internal DirectoryUser(string server, SearchResultEntry entry)
            {
                Server = server;
                Sid = new SecurityIdentifier(BinaryValue(entry, "objectSid"), 0);
                string account = (string)entry.Attributes["sAMAccountName"][0];
                string name = (string)entry.Attributes["displayName"]?[0] ?? (string)entry.Attributes["cn"][0];
                string login = account.EndsWith("$", StringComparison.Ordinal) ? account :
                    (string)entry.Attributes["userPrincipalName"]?[0] ?? account;
                label = name + " (" + login + ")";
            }

            public override string ToString() => label;
        }

        internal (DirectoryUser[] Users, bool More) FindUsers(string query)
        {
            // An unqualified catalog search spans the forest. A qualified query must stay in the named domain.
            string[] parts = query.Trim().Split('\\');
            string prefix = parts[parts.Length - 1].Trim();
            if (parts.Length > 2 || prefix.Length == 0 || (parts.Length == 2 && parts[0].Length == 0))
                throw new ArgumentException(@"Enter a name, sign-in name or DOMAIN\name.");
            string domainName = null, forestName = null;
            if (parts.Length == 2)
                using (var domain = Domain.GetDomain(new DirectoryContext(DirectoryContextType.Domain, parts[0])))
                {
                    domainName = domain.Name;
                    if (UseGlobalCatalog)
                        using (var forest = domain.Forest)
                            forestName = forest.Name;
                }
            using (var ldap = Connect(UseGlobalCatalog ? CatalogServer(forestName) : domainName, UseGlobalCatalog))
            {
                var root = RootDse(ldap, "defaultNamingContext", "dnsHostName");
                string term = EscapeText(prefix) + "*";
                string filter = $"(&{EligibleAccount}(|(sAMAccountName={term})(userPrincipalName={term})" +
                    $"(displayName={term})(cn={term})(givenName={term})(sn={term})" +
                    $"(dNSHostName={term})(servicePrincipalName={term})))";
                string searchRoot = (string)root["defaultNamingContext"][0];
                if (UseGlobalCatalog)
                    searchRoot = domainName == null ? "" :
                        string.Join(",", domainName.Split('.').Select(s => "DC=" + s));
                SecurityIdentifier domainSid = null;
                if (UseGlobalCatalog && domainName != null)
                {
                    var partition = FindOne(ldap, searchRoot, "(objectClass=domainDNS)",
                        SearchScope.Base, "objectSid");
                    domainSid = new SecurityIdentifier(BinaryValue(partition, "objectSid"), 0);
                }
                var search = new SearchRequest(searchRoot, filter,
                    SearchScope.Subtree, "objectSid", "sAMAccountName", "displayName", "userPrincipalName", "cn");
                if (UseGlobalCatalog)
                    search.Controls.Add(new SearchOptionsControl(domainName == null ?
                        SearchOption.PhantomRoot : SearchOption.DomainScope));

                // A GC subtree rooted at a parent domain can contain child domains. Count actual domain matches.
                const int displayLimit = 50;
                string server = (string)root["dnsHostName"][0];
                var users = PagedEntries(ldap, search, displayLimit + 1).Select(e => new DirectoryUser(server, e))
                    .Where(u => domainSid == null || domainSid.Equals(u.Sid.AccountDomainSid))
                    .Take(displayLimit + 1).ToArray();
                var visible = users.Take(displayLimit)
                    .OrderBy(u => u.ToString(), StringComparer.CurrentCultureIgnoreCase);
                return (visible.ToArray(), users.Length > displayLimit);
            }
        }

        internal DirectoryUser ResolveRequester(string requester)
        {
            // Resolve the CA-approved enrollee in its own domain, including an authorized on-behalf-of request.
            int separator = requester?.IndexOf('\\') ?? -1;
            if (separator < 1 || separator == requester.Length - 1)
                throw new InvalidDataException("The CA did not supply a domain-qualified requester account.");
            var sid = (SecurityIdentifier)new NTAccount(requester).Translate(typeof(SecurityIdentifier));
            var context = new DirectoryContext(DirectoryContextType.Domain, requester.Substring(0, separator));
            using (var domain = Domain.GetDomain(context))
            {
                string server = domain.Name;
                if (UseGlobalCatalog)
                    using (var forest = domain.Forest)
                        server = CatalogServer(forest.Name);
                return new DirectoryUser(server, domain.Name, sid, requester);
            }
        }

        internal Dictionary<string, byte[][]> ReadRuleUser(DirectoryUser user, string[] attributes,
            string lookupAttribute, string lookupValue, string[] groups, HashSet<string> memberships,
            out string source)
        {
            string server = user.Server;
            string filter = $"(&{EligibleAccount}(objectSid={EscapeSid(user.Sid)}))";
            if (UseGlobalCatalog)
            {
                // Lookups, group checks and attributes outside the catalog always need the full replica below.
                if (lookupAttribute == null && groups.Length == 0 && CatalogCanSupply(server, attributes))
                    using (var gc = Connect(server, true))
                    {
                        var entry = FindOne(gc, "", filter, SearchScope.Subtree, WithVersion(attributes));
                        if (attributes.All(entry.Attributes.Contains))
                        {
                            source = "Global catalog " + server;
                            return ReadValues(gc, entry, attributes);
                        }
                    }

                // Recheck eligibility and every input together on a full replica of the SID's own domain.
                server = user.Domain;
                if (server == null)
                {
                    var context = new DirectoryContext(DirectoryContextType.Domain, user.AccountName.Split('\\')[0]);
                    using (var owner = Domain.GetDomain(context))
                        server = owner.Name;
                }
            }
            using (var ldap = Connect(server))
            {
                var root = RootDse(ldap, "defaultNamingContext", "dnsHostName");
                string domainDn = (string)root["defaultNamingContext"][0];
                IEnumerable<string> requested = attributes;
                if (groups.Length != 0)
                    requested = requested.Append("primaryGroupID");
                if (lookupAttribute != null)
                {
                    // Resolve the exact request value independently, then verify the native policy's enrollee SID.
                    filter = $"(&{EligibleAccount}({lookupAttribute}={EscapeText(lookupValue)}))";
                    requested = requested.Append("objectSid");
                }
                SearchResultEntry entry;
                try { entry = FindOne(ldap, domainDn, filter, SearchScope.Subtree, WithVersion(requested)); }
                catch (Exception error) when (lookupAttribute != null && (error is InvalidDataException ||
                    (error as DirectoryOperationException)?.Response?.ResultCode == ResultCode.SizeLimitExceeded))
                {
                    throw new InvalidDataException("The request value must match exactly one enabled AD account " +
                        $"by '{lookupAttribute}' in the enrollee's domain.", error);
                }
                if (lookupAttribute != null &&
                    !user.Sid.Equals(new SecurityIdentifier(BinaryValue(entry, "objectSid"), 0)))
                    throw new InvalidDataException("The request property identifies a different AD account " +
                        "from the CA-approved enrollee.");
                if (groups.Length != 0)
                    ReadMemberships(ldap, domainDn, entry, user.Sid, groups, memberships);
                source = "Domain controller " + (string)root["dnsHostName"][0];
                return ReadValues(ldap, entry, attributes);
            }
        }

        private static void ReadMemberships(LdapConnection home, string domainDn, SearchResultEntry entry,
            SecurityIdentifier sid, string[] groups, HashSet<string> matches)
        {
            // Primary membership is stored as a RID rather than a member link. Include that group and its parents.
            var primarySid = new SecurityIdentifier(sid.AccountDomainSid.Value + "-" +
                (string)entry.Attributes["primaryGroupID"][0]);
            string escapedSid = EscapeSid(primarySid);
            const string chain = ":1.2.840.113556.1.4.1941:=";
            string identities = $"(|(distinguishedName={EscapeText(entry.DistinguishedName)})(objectSid={escapedSid}))";
            foreach (string group in groups)
            {
                string target = EscapeText(group);
                string membership = $"(|(memberOf{chain}{target})" +
                    $"(&(objectSid={escapedSid})(distinguishedName={target})))";
                var query = new SearchRequest(domainDn, $"(&{identities}{membership})", SearchScope.Subtree, "1.1");
                if (((SearchResponse)home.SendRequest(query)).Entries.Count != 0)
                    matches.Add(group);
            }
            if (matches.Count == groups.Length)
                return;

            // A DC can stop following links at a naming-context boundary. Continue from discovered groups on
            // the full replicas of the other forest domains, still using AD's transitive matching rule.
            var root = RootDse(home, "configurationNamingContext");
            var namingContexts = new SearchRequest("CN=Partitions," + root["configurationNamingContext"][0],
                "(&(objectClass=crossRef)(systemFlags:1.2.840.113556.1.4.803:=2)(!(enabled=FALSE)))",
                SearchScope.OneLevel, "nCName", "dnsRoot");
            var domains = ((SearchResponse)home.SendRequest(namingContexts)).Entries.Cast<SearchResultEntry>()
                .Select(e => (Dn: (string)e.Attributes["nCName"][0], Dns: (string)e.Attributes["dnsRoot"][0]))
                .ToArray();
            if (domains.Length <= 1)
                return;
            var primary = FindOne(home, domainDn, $"(&(objectClass=group)(objectSid={escapedSid}))",
                SearchScope.Subtree, "1.1");
            var seen = new HashSet<string>(RuleFile.Names) { entry.DistinguishedName, primary.DistinguishedName };
            var frontier = seen.Select(dn => (Dn: dn, ExpandedIn: (string)null)).ToList();
            // Let each replica resolve configured DN spellings to stable group identities once.
            var targets = new Dictionary<Guid, List<string>>();
            var indexed = new HashSet<string>(RuleFile.Names);
            while (frontier.Count != 0)
            {
                var next = new List<(string Dn, string ExpandedIn)>();
                foreach (var partition in domains)
                {
                    var seeds = frontier.Where(g => !RuleFile.Names.Equals(g.ExpandedIn, partition.Dn))
                        .Select(g => g.Dn).ToArray();
                    if (seeds.Length == 0)
                        continue;
                    using (var remote = RuleFile.Names.Equals(domainDn, partition.Dn) ? null : Connect(partition.Dns))
                    {
                        var connection = remote ?? home;
                        if (indexed.Add(partition.Dn))
                            foreach (string target in groups.Where(g => !matches.Contains(g)))
                            {
                                var lookup = new SearchRequest(partition.Dn,
                                    $"(&(objectClass=group)(distinguishedName={EscapeText(target)}))",
                                    SearchScope.Subtree, "objectGUID");
                                var response = (SearchResponse)connection.SendRequest(lookup);
                                foreach (SearchResultEntry group in response.Entries)
                                {
                                    var id = new Guid(BinaryValue(group, "objectGUID"));
                                    if (!targets.TryGetValue(id, out var names))
                                        targets.Add(id, names = new List<string>());
                                    names.Add(target);
                                }
                            }
                        for (int i = 0; i < seeds.Length; i += 32)
                        {
                            string links = string.Concat(seeds.Skip(i).Take(32).Select(dn =>
                                $"(member{chain}{EscapeText(dn)})"));
                            var search = new SearchRequest(partition.Dn, $"(&(objectClass=group)(|{links}))",
                                SearchScope.Subtree, "objectGUID");
                            foreach (var group in PagedEntries(connection, search))
                            {
                                string dn = group.DistinguishedName;
                                var id = new Guid(BinaryValue(group, "objectGUID"));
                                if (targets.TryGetValue(id, out var names))
                                    matches.UnionWith(names);
                                if (matches.Count == groups.Length)
                                    return;
                                if (seen.Add(dn))
                                    next.Add((dn, partition.Dn));
                            }
                        }
                    }
                }
                frontier = next;
            }
        }

        private bool CatalogCanSupply(string server, string[] attributes)
        {
            // A present linked or constructed attribute can still be incomplete on a GC. Check the forest schema.
            string prefix = server + "\\";
            var missing = attributes.Where(a => !catalogAttributes.ContainsKey(prefix + a)).ToArray();
            if (missing.Length != 0)
                using (var ldap = Connect(server))
                {
                    var root = RootDse(ldap, "schemaNamingContext");
                    for (int i = 0; i < missing.Length; i += 64)
                    {
                        var batch = missing.Skip(i).Take(64).ToArray();
                        string names = string.Concat(batch.Select(a =>
                            "(lDAPDisplayName=" + EscapeText(a) + ")"));
                        const string bit = ":1.2.840.113556.1.4.803:=";
                        string filter = $"(&(objectClass=attributeSchema)(|{names})(!(linkID=*))" +
                            $"(!(systemFlags{bit}4))(|(isMemberOfPartialAttributeSet=TRUE)(systemFlags{bit}2)))";
                        var query = new SearchRequest((string)root["schemaNamingContext"][0], filter,
                            SearchScope.OneLevel, "lDAPDisplayName");
                        var entries = ((SearchResponse)ldap.SendRequest(query)).Entries;
                        var namesInCatalog = entries.Cast<SearchResultEntry>()
                            .Select(e => (string)e.Attributes["lDAPDisplayName"][0]);
                        var safe = new HashSet<string>(namesInCatalog, StringComparer.OrdinalIgnoreCase);
                        foreach (string name in batch)
                            catalogAttributes[prefix + name] = safe.Contains(name);
                    }
                }
            return attributes.All(a => catalogAttributes[prefix + a]);
        }

        private static string[] WithVersion(IEnumerable<string> attributes) =>
            attributes.Append("objectGUID").Append("uSNChanged").Distinct(RuleFile.Names).ToArray();

        private static Dictionary<string, byte[][]> ReadValues(LdapConnection ldap, SearchResultEntry entry,
            string[] attributes)
        {
            // Preserve bytes and retrieve all ranges before evaluating a rule.
            var values = new Dictionary<string, byte[][]>(StringComparer.OrdinalIgnoreCase);
            foreach (string name in attributes)
            {
                var data = entry.Attributes.Contains(name) && entry.Attributes[name].Count != 0 ?
                    entry.Attributes[name].GetValues(typeof(byte[])).Cast<byte[]>().ToArray() :
                    ReadRanges(ldap, entry, name);
                if (data != null)
                    values.Add(name, data);
            }
            return values;
        }

        private static byte[][] ReadRanges(LdapConnection ldap, SearchResultEntry entry, string name)
        {
            // Read all pages of a stored attribute at the revision that passed the enrollee or template lookup.
            string prefix = name + ";range=";
            if (!entry.Attributes.AttributeNames.Cast<string>().Any(n =>
                n.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)))
                return null;
            string revision = (string)entry.Attributes["uSNChanged"][0];
            string guid = "\\" + BitConverter.ToString(BinaryValue(entry, "objectGUID")).Replace("-", "\\");
            string filter = $"(&(objectGUID={guid})(uSNChanged={EscapeText(revision)}))";
            var schema = RootDse(ldap, "schemaNamingContext");
            var attribute = FindOne(ldap, (string)schema["schemaNamingContext"][0],
                $"(&(objectClass=attributeSchema)(lDAPDisplayName={EscapeText(name)}))", SearchScope.OneLevel,
                "linkID", "systemFlags");
            int.TryParse((string)attribute.Attributes["linkID"]?[0], out int link);
            int.TryParse((string)attribute.Attributes["systemFlags"]?[0], out int flags);
            bool derived = (link & 1) != 0 || (flags & 4) != 0;
            string WaterMark() => (string)RootDse(ldap, "highestCommittedUSN")["highestCommittedUSN"][0];

            // Backlinks and constructed values can change when another object changes on the same replica.
            for (int attempt = 0; attempt < 3; attempt++)
            {
                string before = derived ? WaterMark() : null;
                var values = new List<byte[]>();
                while (true)
                {
                    int first = values.Count;
                    string range = prefix + first.ToString(CultureInfo.InvariantCulture) + "-";
                    var page = FindOne(ldap, entry.DistinguishedName, filter, SearchScope.Base, range + "*");
                    string key = page.Attributes.AttributeNames.Cast<string>().SingleOrDefault(n =>
                        n.StartsWith(range, StringComparison.OrdinalIgnoreCase));
                    if (key == null)
                    {
                        if (first != 0)
                            throw new InvalidDataException(
                                $"Directory attribute '{name}' returned an incomplete range.");
                        if (page.Attributes.Contains(name))
                            values.AddRange(page.Attributes[name].GetValues(typeof(byte[])).Cast<byte[]>());
                        break;
                    }
                    values.AddRange(page.Attributes[key].GetValues(typeof(byte[])).Cast<byte[]>());
                    string last = key.Substring(range.Length);
                    if (last == "*")
                        break;
                    if (values.Count <= first || values.Count - 1 != int.Parse(last, CultureInfo.InvariantCulture))
                        throw new InvalidDataException($"Directory attribute '{name}' returned an inconsistent range.");
                }
                if (!derived || before == WaterMark())
                    return values.Count == 0 ? null : values.ToArray();
            }
            throw new InvalidDataException($"Directory attribute '{name}' changed during retrieval.");
        }
    }
}
