using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Xml;
using System.Xml.Linq;
using System.Xml.Schema;

namespace CertTailor
{
    internal static class RuleFile
    {
        internal static readonly StringComparer Names = StringComparer.OrdinalIgnoreCase;
        private static readonly XmlSchemaSet Schema = LoadSchema();

        private static XmlSchemaSet LoadSchema()
        {
            var schemas = new XmlSchemaSet { XmlResolver = null };
            using (var stream = typeof(RuleFile).Assembly.GetManifestResourceStream("CertTailor.Rules.xsd"))
            using (var reader = XmlReader.Create(stream))
                schemas.Add(null, reader);
            schemas.Compile();
            return schemas;
        }

        internal static XDocument Read(Stream stream)
        {
            var settings = new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = 1024 * 1024
            };
            using (var reader = XmlReader.Create(stream, settings))
                return XDocument.Load(reader, LoadOptions.SetLineInfo);
        }

        internal static string Key(XElement element, string attribute) => ((string)element.Attribute(attribute)).Trim();
        internal static bool AuditOnly(XDocument document) => (bool?)document.Root.Attribute("auditOnly") ?? false;
        internal static bool IsAuditRule(XElement rule) => (bool?)rule?.Attribute("auditOnly") ?? false;
        internal static bool UsesGlobalCatalog(XDocument document) => (bool?)document.Root.Attribute("useGlobalCatalog")
            ?? false;

        internal static Dictionary<string, XElement[]> Bind(XDocument document) => BindDocument(document, false);

        internal static Dictionary<string, XElement[]> BindForEditor(XDocument document) =>
            BindDocument(document, document.Root?.Name == "ExitRules");

        internal static Dictionary<string, XElement[]> BindDocument(XDocument document, bool exit)
        {
            // Resolve names before any CA or directory access. Assignment order is independent of library order.
            string root = exit ? "ExitRules" : "CertificateRules";
            if (document.Root?.Name != root)
                throw new InvalidDataException($"The file requires a {root} root element.");
            document.Validate(Schema, null);
            var library = new Dictionary<string, XElement>(Names);
            foreach (var rule in document.Root.Elements("Rule"))
            {
                string name = Key(rule, "name");
                if (library.ContainsKey(name))
                    throw new InvalidDataException($"Rule '{name}' is defined more than once.");
                CertificateRules.ValidateContents(rule);
                if (exit)
                    ExitActions.Validate(rule);
                library.Add(name, rule);
            }

            var templates = new Dictionary<string, XElement[]>(Names);
            foreach (var template in document.Root.Elements("Template"))
            {
                string id = Key(template, "id");
                var lookup = template.Attribute("lookupRequestProperty");
                if ((lookup == null) != (template.Attribute("lookupUserAttribute") == null))
                    throw new InvalidDataException($"Template '{id}' requires both account lookup fields.");
                if (lookup != null)
                    RequestProperties.Canonical(lookup.Value);
                if (templates.ContainsKey(id))
                    throw new InvalidDataException($"Template '{id}' is defined more than once.");
                var rules = new List<XElement>();
                var used = new HashSet<string>(Names);
                foreach (var assignment in template.Elements())
                {
                    if (assignment.Name == "Rule")
                    {
                        CertificateRules.ValidateContents(assignment);
                        rules.Add(assignment);
                        continue;
                    }
                    string name = Key(assignment, "rule");
                    XElement definition;
                    if (!library.TryGetValue(name, out definition))
                        throw new InvalidDataException($"Template '{id}' refers to unknown rule '{name}'.");
                    if (!used.Add(name))
                        throw new InvalidDataException($"Template '{id}' assigns rule '{name}' more than once.");
                    rules.Add(definition);
                }
                templates.Add(id, rules.ToArray());
            }
            return templates;
        }

        internal static void InsertRule(XDocument document, XElement rule)
        {
            var firstTemplate = document.Root.Element("Template");
            if (firstTemplate == null)
                document.Root.Add(rule);
            else
                firstTemplate.AddBeforeSelf(rule);
        }

        internal static XDocument OpenForEditing(Stream stream)
        {
            // Give inline rules unique library names while retaining their template position and content.
            var document = Read(stream);
            BindForEditor(document);
            var names = new HashSet<string>(document.Root.Elements("Rule").Select(r => Key(r, "name")), Names);
            foreach (var template in document.Root.Elements("Template").ToArray())
            {
                int number = 0;
                foreach (var rule in template.Elements("Rule").ToArray())
                {
                    string name;
                    do { name = Key(template, "id") + " Rule " + ++number; } while (!names.Add(name));
                    rule.ReplaceWith(new XElement("Apply", new XAttribute("rule", name)));
                    rule.SetAttributeValue("name", name);
                    InsertRule(document, rule);
                }
            }
            return document;
        }
    }
}
