using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

namespace CertTailor
{
    [ComImport, Guid("4BA9EB90-732C-11D0-8816-00A0C903B83C"), InterfaceType(ComInterfaceType.InterfaceIsDual)]
    internal interface ICertServerExit
    {
        void SetContext(int context);
        object GetRequestProperty(string name, int type);
        string GetRequestAttribute(string name);
        [PreserveSig] int GetCertificateProperty(string name, int type, out NativeVariant value);
        object GetCertificateExtension(string name, int type);
        int GetCertificateExtensionFlags();
        void EnumerateExtensionsSetup(int flags);
        string EnumerateExtensions();
        void EnumerateExtensionsClose();
        void EnumerateAttributesSetup(int flags);
        string EnumerateAttributes();
        void EnumerateAttributesClose();
    }

    internal sealed class ExitRequest : IDisposable
    {
        private const int PropertyEmpty = unchecked((int)0x80094004);
        private readonly ICertServerExit server;
        private readonly Dictionary<string, string> properties = new Dictionary<string, string>(RuleFile.Names);

        internal ExitRequest(int context)
        {
            server = (ICertServerExit)Activator.CreateInstance(Type.GetTypeFromProgID(
                "CertificateAuthority.ServerExit", true));
            try { server.SetContext(context); }
            catch { Dispose(); throw; }
        }

        internal string Property(string name)
        {
            if (!properties.TryGetValue(name, out var value))
                properties.Add(name, value = RequestProperties.ReadProperty(server.GetRequestProperty, name));
            return value;
        }

        internal string Template(out string source)
        {
            string id = (string)CertificateProperty("CertificateTemplate", 4);
            source = "Certificate";
            if (!string.IsNullOrEmpty(id))
                return id;
            source = "RequestAttribute";
            try { return server.GetRequestAttribute("CertificateTemplate"); }
            catch (COMException e) when (e.HResult == PropertyEmpty) { return null; }
        }

        [DllImport("oleaut32.dll")]
        private static extern uint SysStringByteLen(IntPtr bstr);

        private object CertificateProperty(string name, int type)
        {
            int hr = server.GetCertificateProperty(name, type, out var value);
            try
            {
                if (hr == PropertyEmpty)
                    return null;
                Marshal.ThrowExceptionForHR(hr);
                if (value.Type == 0 || value.Pointer == IntPtr.Zero)
                    return null;
                if (value.Type != 8)
                    throw new InvalidDataException($"Unexpected certificate property type for '{name}'.");
                if (type == 4)
                    return Marshal.PtrToStringBSTR(value.Pointer);

                // Certificate DER is a byte-counted BSTR and may have an odd length.
                var bytes = new byte[checked((int)SysStringByteLen(value.Pointer))];
                Marshal.Copy(value.Pointer, bytes, 0, bytes.Length);
                return bytes;
            }
            finally { NativeVariant.VariantClear(ref value); }
        }

        private object State(string name, int type)
        {
            try
            {
                object value = server.GetRequestProperty(name, type);
                return value is DateTime date ? DateTime.SpecifyKind(date, DateTimeKind.Utc).ToString("o") : value;
            }
            catch (COMException e) when (e.HResult == PropertyEmpty) { return null; }
        }

        private object Certificate()
        {
            var raw = (byte[])CertificateProperty("RawCertificate", 3);
            if (raw == null || raw.Length == 0)
                return null;
            using (var cert = new X509Certificate2(raw))
                return new
                {
                    cert.Subject, cert.Issuer, cert.SerialNumber, cert.Thumbprint,
                    NotBeforeUtc = cert.NotBefore.ToUniversalTime().ToString("o"),
                    NotAfterUtc = cert.NotAfter.ToUniversalTime().ToString("o"),
                    DerBase64 = Convert.ToBase64String(raw),
                    Extensions = cert.Extensions.Cast<X509Extension>().Select(e => new
                        { Oid = e.Oid.Value, e.Critical, DerBase64 = Convert.ToBase64String(e.RawData) }).ToArray()
                };
        }

        internal Dictionary<string, object> Metadata(ExitActions.Event kind, RuleInputs inputs,
            DirectoryLookup.DirectoryUser account, string source, string template, string templateSource)
        {
            foreach (string name in RequestProperties.Names)
                Property(name);
            var attributes = new Dictionary<string, string>(RuleFile.Names);
            server.EnumerateAttributesSetup(0);
            try
            {
                string name;
                while (!string.IsNullOrEmpty(name = server.EnumerateAttributes()))
                    attributes[name] = server.GetRequestAttribute(name);
            }
            finally { server.EnumerateAttributesClose(); }

            return new Dictionary<string, object>
            {
                ["Request"] = new
                {
                    Id = State("RequestID", 1), Requester = Property("RequesterName"), Properties = properties,
                    Attributes = attributes, Disposition = State("Disposition", 1),
                    StatusCode = State("StatusCode", 1),
                    DispositionMessage = State("DispositionMessage", 4), ResolvedUtc = State("ResolvedWhen", 2)
                },
                ["Template"] = new { Id = template, Source = templateSource,
                    Attributes = RuleInputs.Describe(inputs.Template) },
                ["User"] = new { Name = Property("RequesterName"), Sid = account?.Sid.Value,
                    DirectorySource = source, Attributes = RuleInputs.Describe(inputs.User),
                    MatchedGroups = inputs.Groups },
                ["Certificate"] = kind == ExitActions.Event.Denied || kind == ExitActions.Event.Pending ? null :
                    Certificate(),
                ["Revocation"] = kind == ExitActions.Event.Revoked ? new { Reason = State("RevokedReason", 1),
                    RevokedUtc = State("RevokedWhen", 2), EffectiveUtc = State("RevokedEffectiveWhen", 2) } : null
            };
        }

        public void Dispose() => Marshal.ReleaseComObject(server);
    }
}
