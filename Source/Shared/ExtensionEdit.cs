using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace CertTailor
{
    internal sealed class ExtensionEdit
    {
        internal const string KeyUsageOid = "2.5.29.15", SubjectAlternativeNameOid = "2.5.29.17",
            ExtendedKeyUsageOid = "2.5.29.37", IssuancePoliciesOid = "2.5.29.32",
            ApplicationPoliciesOid = "1.3.6.1.4.1.311.21.10";

        internal readonly byte[] Value;
        internal readonly bool Remove;

        internal ExtensionEdit(byte[] value, bool remove)
        {
            Value = value;
            Remove = remove;
        }

        internal byte[] Apply(string oid, byte[] original)
        {
            if (oid == KeyUsageOid)
            {
                var flags = ReadKeyUsage(original);
                var selected = ReadKeyUsage(Value);
                var updated = Remove ? flags & ~selected : flags | selected;
                if (updated == flags)
                    return original;
                ValidateKeyUsage(updated);
                return new X509KeyUsageExtension(updated, false).RawData;
            }

            // Compare entries by identity and carry their full encoding forward, including policy qualifiers.
            var current = Der.ReadSequence(original);
            if (original != null && (oid == ExtendedKeyUsageOid || IsPolicy(oid)) &&
                ReadOids(oid, original).Count() != current.Length)
                throw new InvalidDataException("The extension contains an invalid object identifier.");
            var selectedEntries = Der.ReadSequence(Value);
            var identities = new HashSet<string>((Remove ? selectedEntries : current)
                .Select(entry => Identity(oid, entry)), StringComparer.Ordinal);
            var result = Remove
                ? current.Where(entry => !identities.Contains(Identity(oid, entry))).ToArray()
                : current.Concat(selectedEntries.Where(entry => identities.Add(Identity(oid, entry)))).ToArray();
            if (result.Length == current.Length)
                return original;
            if (result.Length == 0)
                throw new InvalidDataException("Use Remove Extension to remove the final entry.");
            return Der.Wrap(0x30, result.SelectMany(entry => entry).ToArray());
        }

        internal static bool IsPolicy(string oid) => oid == IssuancePoliciesOid || oid == ApplicationPoliciesOid;

        internal static byte[] EncodeOid(string extension, string oid)
        {
            // A single OID sequence is also the PolicyInformation for a policy without qualifiers.
            var usages = new OidCollection { new Oid(oid, null) };
            var encoded = new X509EnhancedKeyUsageExtension(usages, false).RawData;
            return IsPolicy(extension) ? Der.Wrap(0x30, encoded) : encoded;
        }

        internal static IEnumerable<string> ReadOids(string extension, byte[] bytes)
        {
            if (IsPolicy(extension))
                bytes = Der.Wrap(0x30, Der.ReadSequence(bytes).SelectMany(PolicyIdentifier).ToArray());
            return new X509EnhancedKeyUsageExtension(new AsnEncodedData(bytes), false)
                .EnhancedKeyUsages.Cast<Oid>().Select(usage => usage.Value);
        }

        internal static X509KeyUsageFlags ReadKeyUsage(byte[] bytes)
        {
            if (bytes == null)
                return X509KeyUsageFlags.None;
            if (!Der.IsValue(bytes) || bytes[0] != 0x03)
                throw new InvalidDataException("The Key Usage extension requires a DER bit string.");
            var flags = new X509KeyUsageExtension(new AsnEncodedData(bytes), false).KeyUsages;
            if (flags == X509KeyUsageFlags.None)
                throw new InvalidDataException("The Key Usage extension requires at least one flag.");
            return flags;
        }

        internal static void ValidateKeyUsage(X509KeyUsageFlags flags)
        {
            if (flags == X509KeyUsageFlags.None)
                throw new InvalidDataException("Key Usage requires a flag. Use Remove Extension to clear it.");
            // The first byte contains eight usages. Only Decipher Only is defined in the second.
            if (((int)flags & ~0x80ff) != 0)
                throw new InvalidDataException("Key Usage contains undefined flags.");
            if ((flags & (X509KeyUsageFlags.EncipherOnly | X509KeyUsageFlags.DecipherOnly)) != 0 &&
                (flags & X509KeyUsageFlags.KeyAgreement) == 0)
                throw new InvalidDataException("Encipher Only and Decipher Only require Key Agreement.");
        }

        internal static string Identity(string oid, byte[] entry)
        {
            if (IsPolicy(oid))
                entry = PolicyIdentifier(entry);
            if ((IsPolicy(oid) || oid == ExtendedKeyUsageOid) && entry[0] != 0x06)
                throw new InvalidDataException("The extension requires an object identifier for each entry.");
            if (oid == SubjectAlternativeNameOid && entry[0] == 0x82)
            {
                // Match DNS names without case and preserve the spelling already on the certificate.
                int offset = entry[1] < 128 ? 2 : 2 + (entry[1] & 127);
                return "DNS:" + Encoding.ASCII.GetString(entry, offset, entry.Length - offset).ToUpperInvariant();
            }
            return Convert.ToBase64String(entry);
        }

        private static byte[] PolicyIdentifier(byte[] entry)
        {
            var parts = Der.ReadSequence(entry);
            if (parts.Length > 2 || parts[0][0] != 0x06 || (parts.Length == 2 && parts[1][0] != 0x30))
                throw new InvalidDataException("Each certificate policy requires an OID and optional qualifiers.");
            return parts[0];
        }
    }

    internal static class Der
    {
        internal static bool IsValue(byte[] bytes)
        {
            if (!TryRead(bytes, 0, out int offset, out int end) || end != bytes.Length)
                return false;
            if ((bytes[0] & 0x20) == 0)
                return true;

            // Each constructed value must contain complete children within its own length.
            var ends = new Stack<int>();
            ends.Push(end);
            while (offset < bytes.Length)
            {
                while (offset == ends.Peek())
                    ends.Pop();
                if (!TryRead(bytes, offset, out int content, out int next) || next > ends.Peek())
                    return false;
                bool constructed = (bytes[offset] & 0x20) != 0;
                if (constructed)
                    ends.Push(next);
                offset = constructed ? content : next;
            }
            return true;
        }

        internal static byte[][] ReadSequence(byte[] bytes)
        {
            if (bytes == null)
                return Array.Empty<byte[]>();
            if (!TryRead(bytes, 0, out int start, out int end) || bytes[0] != 0x30 ||
                end != bytes.Length || start == end)
                throw new InvalidDataException("The extension requires a nonempty DER sequence.");

            // Keep whole child values so editing a list doesn't reinterpret existing entries.
            var entries = new List<byte[]>();
            while (start < end)
            {
                if (!TryRead(bytes, start, out _, out int next))
                    throw new InvalidDataException("The extension contains an incomplete DER value.");
                var entry = new byte[next - start];
                Buffer.BlockCopy(bytes, start, entry, 0, entry.Length);
                entries.Add(entry);
                start = next;
            }
            return entries.ToArray();
        }

        internal static byte[] Wrap(byte tag, byte[] content)
        {
            // Use the shortest definite length for the encoded value.
            int lengthBytes = 0;
            if (content.Length >= 128)
                for (int n = content.Length; n != 0; n >>= 8)
                    lengthBytes++;
            var encoded = new byte[2 + lengthBytes + content.Length];
            encoded[0] = tag;
            encoded[1] = (byte)(lengthBytes == 0 ? content.Length : 128 | lengthBytes);
            for (int index = 0; index < lengthBytes; index++)
                encoded[1 + lengthBytes - index] = (byte)(content.Length >> (8 * index));
            Buffer.BlockCopy(content, 0, encoded, 2 + lengthBytes, content.Length);
            return encoded;
        }

        private static bool TryRead(byte[] bytes, int offset, out int start, out int end)
        {
            start = end = 0;
            if (bytes.Length - offset < 2 || bytes[offset] == 0)
                return false;
            if ((bytes[offset++] & 31) == 31)
            {
                if (bytes[offset] < 31 || bytes[offset] == 128)
                    return false;
                while (offset < bytes.Length && (bytes[offset++] & 128) != 0) { }
                if (offset == bytes.Length)
                    return false;
            }

            // Reject indefinite, nonminimal and out-of-bounds lengths.
            long length = bytes[offset++];
            if (length >= 128)
            {
                int count = (int)length & 127;
                if (count == 0 || count > 4 || count > bytes.Length - offset || bytes[offset] == 0)
                    return false;
                length = 0;
                for (int i = 0; i < count; i++)
                    length = (length << 8) | bytes[offset++];
                if (length < 128)
                    return false;
            }
            if (length > bytes.Length - offset)
                return false;
            start = offset;
            end = offset + (int)length;
            return true;
        }
    }
}
