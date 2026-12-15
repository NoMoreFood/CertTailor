using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

[assembly: ComVisible(false)]
[assembly: System.Runtime.CompilerServices.InternalsVisibleTo("CertTailor.Editor")]

namespace CertTailor
{
    // AD CS queries both policy IIDs. Each dual interface needs its complete native vtable.
    [ComImport, ComVisible(true), Guid("38BB5A00-7636-11D0-B413-00A0C91BBF8C")]
    [InterfaceType(ComInterfaceType.InterfaceIsDual)]
    public interface ICertPolicy
    {
        void Initialize(string config);
        int VerifyRequest(string config, int context, int newRequest, int flags);
        string GetDescription();
        void ShutDown();
    }

    [ComImport, ComVisible(true), Guid("3DB4910E-8001-4BF1-AA1B-F43A808317A0")]
    [InterfaceType(ComInterfaceType.InterfaceIsDual)]
    public interface ICertPolicy2
    {
        void Initialize(string config);
        int VerifyRequest(string config, int context, int newRequest, int flags);
        string GetDescription();
        void ShutDown();
        [DispId(0x60030000)] ICertManageModule GetManageModule();
    }

    [ComImport, ComVisible(true), Guid("E7D7AD42-BD3D-11D1-9A4D-00C04FC297EB")]
    [InterfaceType(ComInterfaceType.InterfaceIsDual)]
    public interface ICertManageModule
    {
        [PreserveSig]
        int GetProperty(string config, string storage, string name, int flags, out object value);
        [PreserveSig]
        int SetProperty(string config, string storage, string name, int flags, [In] ref object value);
        [PreserveSig]
        int Configure(string config, string storage, int flags);
    }

    [ComImport, Guid("AA000922-FFBE-11CF-8800-00A0C903B83C"), InterfaceType(ComInterfaceType.InterfaceIsDual)]
    internal interface ICertServerPolicy
    {
        void SetContext(int context);
        object GetRequestProperty(string name, int type);
        string GetRequestAttribute(string name);
        object GetCertificateProperty(string name, int type);
        void SetCertificateProperty(string name, int type, [In] ref object value);
        [PreserveSig]
        int GetCertificateExtension(string oid, int type, out NativeVariant value);
        int GetCertificateExtensionFlags();
        void SetCertificateExtension(string oid, int type, int flags, [In] ref NativeVariant value);
    }

    // A native VARIANT reserves two pointer-sized fields for its largest union member.
    [StructLayout(LayoutKind.Sequential)]
    internal struct NativeVariant
    {
        internal ushort Type;
        private ushort reserved1, reserved2, reserved3;
        internal IntPtr Pointer;
        private IntPtr recordInfo;

        [DllImport("oleaut32.dll")]
        internal static extern IntPtr SysAllocStringByteLen(byte[] bytes, uint length);

        [DllImport("oleaut32.dll")]
        private static extern uint SysStringByteLen(IntPtr value);

        internal byte[] ReadBytes()
        {
            // Certificate DER is a byte-counted BSTR and may have an odd length.
            var bytes = new byte[checked((int)SysStringByteLen(Pointer))];
            Marshal.Copy(Pointer, bytes, 0, bytes.Length);
            return bytes;
        }

        [DllImport("oleaut32.dll")]
        internal static extern int VariantClear(ref NativeVariant value);
    }

    internal sealed class CertificateRequestContext : IDisposable
    {
        private const int CriticalExtension = 1, DisabledExtension = 2;
        internal const int PropertyEmpty = unchecked((int)0x80094004); // CERTSRV_E_PROPERTY_EMPTY
        internal ICertServerPolicy Server { get; }

        internal CertificateRequestContext(int context)
        {
            Server = (ICertServerPolicy)Activator.CreateInstance(Type.GetTypeFromProgID(
                "CertificateAuthority.ServerPolicy", true));
            try
            {
                Server.SetContext(context);
            }
            catch
            {
                Dispose();
                throw;
            }
        }

        internal void SetProperty(string name, int type, object value) =>
            Server.SetCertificateProperty(name, type, ref value);

        internal void EditExtension(string oid, ExtensionEdit edit, bool? critical)
        {
            var original = ReadEnabledExtension(oid, out int flags);
            var edited = edit.Apply(oid, original);
            bool wasCritical = (flags & CriticalExtension) != 0;
            if (edited == original && (edited == null || !critical.HasValue || critical.Value == wasCritical))
                return;
            if (oid == ExtensionEdit.KeyUsageOid)
                SetKeyUsage(edited, critical ?? wasCritical);
            else
                SetExtension(oid, edited, critical ?? wasCritical);
        }

        internal void ValidateKeyUsage(byte[] bytes)
        {
            // A signing CA must be identified by the CA-controlled basic constraints extension.
            if ((ExtensionEdit.ReadKeyUsage(bytes) & X509KeyUsageFlags.KeyCertSign) != 0)
            {
                var constraints = ReadEnabledExtension("2.5.29.19", out _);
                if (constraints == null ||
                    !new X509BasicConstraintsExtension(new AsnEncodedData(constraints), false).CertificateAuthority)
                    throw new InvalidDataException("Certificate Signing requires CA Basic Constraints.");
            }
        }

        internal void SetKeyUsage(byte[] bytes, bool? critical)
        {
            ValidateKeyUsage(bytes);
            SetExtension(ExtensionEdit.KeyUsageOid, bytes, critical);
        }

        private byte[] ReadEnabledExtension(string oid, out int flags) => ReadExtension(oid, false, out flags);

        internal byte[] ReadExtension(string oid, bool includeDisabled, out int flags)
        {
            NativeVariant value = default;
            try
            {
                // A disabled extension stays in the request and is left out of the certificate.
                if (!TryGetExtension(oid, out value, out flags) ||
                    (!includeDisabled && (flags & DisabledExtension) != 0))
                    return null;
                if (value.Type != 8 || value.Pointer == IntPtr.Zero)
                    throw new InvalidDataException("The CA returned invalid extension data.");
                return value.ReadBytes();
            }
            finally
            {
                NativeVariant.VariantClear(ref value);
            }
        }

        private bool TryGetExtension(string oid, out NativeVariant value, out int flags)
        {
            flags = 0;
            int result = Server.GetCertificateExtension(oid, 3, out value);
            if (result == PropertyEmpty)
                return false;
            Marshal.ThrowExceptionForHR(result);
            if (value.Type == 0)
                return false;
            flags = Server.GetCertificateExtensionFlags();
            return true;
        }

        internal void SetExtension(string oid, byte[] bytes, bool? critical)
        {
            // Retain criticality on replacement and retain the current encoded value when disabling an extension.
            if (bytes == null || !critical.HasValue)
            {
                NativeVariant previous = default;
                try
                {
                    bool exists = TryGetExtension(oid, out previous, out int flags);
                    if (bytes == null)
                    {
                        if (exists)
                            Server.SetCertificateExtension(oid, 3, flags | DisabledExtension, ref previous);
                        return;
                    }
                    critical = (flags & CriticalExtension) != 0;
                }
                finally
                {
                    NativeVariant.VariantClear(ref previous);
                }
            }

            // Certificate Services requires a byte-counted BSTR, including the final byte of odd-length DER.
            var value = new NativeVariant
            {
                Type = 8, Pointer = NativeVariant.SysAllocStringByteLen(bytes, checked((uint)bytes.Length))
            };
            if (value.Pointer == IntPtr.Zero)
                throw new OutOfMemoryException();
            try
            {
                Server.SetCertificateExtension(oid, 3, critical.Value ? CriticalExtension : 0, ref value);
            }
            finally
            {
                NativeVariant.VariantClear(ref value);
            }
        }

        public void Dispose() => Marshal.ReleaseComObject(Server);
    }
}
