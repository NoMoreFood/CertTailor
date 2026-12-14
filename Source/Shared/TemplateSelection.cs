using System;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;

namespace CertTailor
{
    // A request can name its template in an attribute, a version 1 name extension and a version 2 OID extension.
    internal static class RequestTemplate
    {
        private const string NameExtension = "1.3.6.1.4.1.311.20.2", OidExtension = "1.3.6.1.4.1.311.21.7";

        internal static string Read(CertificateRequestContext request)
        {
            // shortcut: a held request that only has an OID extension resubmits under its selected template. Store
            // the original identity if that template ever needs selection rules of its own.
            string name = null;
            try { name = request.Server.GetRequestAttribute("CertificateTemplate"); }
            catch (COMException error) when (error.HResult == CertificateRequestContext.PropertyEmpty) { }
            if (!string.IsNullOrEmpty(name))
                return name;
            var bytes = request.ReadExtension(NameExtension, true, out _);
            if (bytes != null && Der.IsValue(bytes) && bytes[0] == 0x1E)
            {
                int offset = bytes[1] < 128 ? 2 : 2 + (bytes[1] & 127);
                return Encoding.BigEndianUnicode.GetString(bytes, offset, bytes.Length - offset);
            }
            bytes = request.ReadExtension(OidExtension, true, out _);
            return bytes == null ? null : ExtensionEdit.ReadOids(ExtensionEdit.ExtendedKeyUsageOid,
                Der.Wrap(0x30, Der.ReadSequence(bytes)[0])).Single();
        }

        internal static bool IsExtension(string oid) => oid == NameExtension || oid == OidExtension;

        internal static void DisableExtensions(CertificateRequestContext request)
        {
            // Windows enables the extension again when it writes the template that it uses.
            request.SetExtension(NameExtension, null, null);
            request.SetExtension(OidExtension, null, null);
        }
    }

    // Raw pointers keep byte-counted BSTR values and error information intact when the calls are forwarded.
    [ComImport, ComVisible(true), Guid("AA000922-FFBE-11CF-8800-00A0C903B83C")]
    [InterfaceType(ComInterfaceType.InterfaceIsDual)]
    public interface ICertServerPolicyForwarder
    {
        [PreserveSig] int SetContext(int context);
        [PreserveSig] int GetRequestProperty(IntPtr name, int type, IntPtr value);
        [PreserveSig] int GetRequestAttribute(IntPtr name, IntPtr value);
        [PreserveSig] int GetCertificateProperty(IntPtr name, int type, IntPtr value);
        [PreserveSig] int SetCertificateProperty(IntPtr name, int type, IntPtr value);
        [PreserveSig] int GetCertificateExtension(IntPtr name, int type, IntPtr value);
        [PreserveSig] int GetCertificateExtensionFlags(IntPtr flags);
        [PreserveSig] int SetCertificateExtension(IntPtr name, int type, int flags, IntPtr value);
        [PreserveSig] int EnumerateExtensionsSetup(int flags);
        [PreserveSig] int EnumerateExtensions(IntPtr name);
        [PreserveSig] int EnumerateExtensionsClose();
        [PreserveSig] int EnumerateAttributesSetup(int flags);
        [PreserveSig] int EnumerateAttributes(IntPtr name);
        [PreserveSig] int EnumerateAttributesClose();
    }

    [ComImport, ComVisible(true), Guid("00000001-0000-0000-C000-000000000046")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    public interface IClassFactory
    {
        [PreserveSig] int CreateInstance(IntPtr outer, [In] ref Guid iid, out IntPtr value);
        [PreserveSig] int LockServer([MarshalAs(UnmanagedType.Bool)] bool locked);
    }

    // Presents the selected template as the only one in the request and forwards every other call.
    [ComVisible(true), ClassInterface(ClassInterfaceType.None)]
    public sealed class TemplateOverride : ICertServerPolicyForwarder
    {
        private readonly ICertServerPolicyForwarder server;
        private readonly string template;
        private bool identified;

        internal TemplateOverride(ICertServerPolicyForwarder server, string template)
        {
            this.server = server;
            this.template = template;
        }

        public int GetRequestAttribute(IntPtr name, IntPtr value)
        {
            if (name == IntPtr.Zero || value == IntPtr.Zero ||
                !RuleFile.Names.Equals(Marshal.PtrToStringBSTR(name), "CertificateTemplate"))
                return server.GetRequestAttribute(name, value);
            Marshal.WriteIntPtr(value, Marshal.StringToBSTR(template));
            return 0;
        }

        public int GetCertificateExtension(IntPtr name, int type, IntPtr value)
        {
            // Windows compares every template identity before it lists the extensions, including disabled ones.
            if (!identified && name != IntPtr.Zero && RequestTemplate.IsExtension(Marshal.PtrToStringBSTR(name)))
                return CertificateRequestContext.PropertyEmpty;
            return server.GetCertificateExtension(name, type, value);
        }

        public int EnumerateExtensionsSetup(int flags)
        {
            identified = true;
            return server.EnumerateExtensionsSetup(flags);
        }

        public int SetContext(int context) => server.SetContext(context);
        public int GetRequestProperty(IntPtr name, int type, IntPtr value) =>
            server.GetRequestProperty(name, type, value);
        public int GetCertificateProperty(IntPtr name, int type, IntPtr value) =>
            server.GetCertificateProperty(name, type, value);
        public int SetCertificateProperty(IntPtr name, int type, IntPtr value) =>
            server.SetCertificateProperty(name, type, value);
        public int GetCertificateExtensionFlags(IntPtr flags) => server.GetCertificateExtensionFlags(flags);
        public int SetCertificateExtension(IntPtr name, int type, int flags, IntPtr value) =>
            server.SetCertificateExtension(name, type, flags, value);
        public int EnumerateExtensions(IntPtr name) => server.EnumerateExtensions(name);
        public int EnumerateExtensionsClose() => server.EnumerateExtensionsClose();
        public int EnumerateAttributesSetup(int flags) => server.EnumerateAttributesSetup(flags);
        public int EnumerateAttributes(IntPtr name) => server.EnumerateAttributes(name);
        public int EnumerateAttributesClose() => server.EnumerateAttributesClose();
    }

    // The Windows policy creates its CA callback object through COM. This process-wide factory wraps that object
    // only while the calling thread verifies a request that uses another template.
    [ComVisible(true), ClassInterface(ClassInterfaceType.None)]
    public sealed class ServerPolicyFactory : IClassFactory, IDisposable
    {
        private const int InProcessServer = 1, MultipleUse = 1;
        [ThreadStatic] internal static string Selected;
        private readonly IClassFactory original;
        private readonly uint cookie;

        [DllImport("ole32.dll", PreserveSig = false)]
        private static extern void CoGetClassObject([In] ref Guid id, int context, IntPtr server, [In] ref Guid iid,
            out IClassFactory factory);
        [DllImport("ole32.dll", PreserveSig = false)]
        private static extern void CoRegisterClassObject([In] ref Guid id,
            [MarshalAs(UnmanagedType.Interface)] IClassFactory factory, int context, int flags, out uint cookie);
        [DllImport("ole32.dll")]
        private static extern int CoRevokeClassObject(uint cookie);

        internal ServerPolicyFactory()
        {
            Guid id = Type.GetTypeFromProgID("CertificateAuthority.ServerPolicy", true).GUID;
            Guid iid = typeof(IClassFactory).GUID;
            CoGetClassObject(ref id, InProcessServer, IntPtr.Zero, ref iid, out original);
            CoRegisterClassObject(ref id, this, InProcessServer, MultipleUse, out cookie);
        }

        public int CreateInstance(IntPtr outer, ref Guid iid, out IntPtr value)
        {
            int result = original.CreateInstance(outer, ref iid, out value);
            if (result < 0 || Selected == null || iid != typeof(ICertServerPolicyForwarder).GUID)
                return result;
            var server = (ICertServerPolicyForwarder)Marshal.GetObjectForIUnknown(value);
            Marshal.Release(value);
            value = Marshal.GetComInterfaceForObject(new TemplateOverride(server, Selected),
                typeof(ICertServerPolicyForwarder));
            return 0;
        }

        public int LockServer(bool locked) => 0;
        public void Dispose() => CoRevokeClassObject(cookie);
    }
}
