using System;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

public static class SigningKey
{
    private const int AcquireCached = 0x01, AcquireSilent = 0x40, AcquireOnlyNCrypt = 0x40000;
    private const int PadPkcs1 = 0x02, SignSilent = 0x40;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct PaddingInfo
    {
        public string Algorithm;
    }

    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern bool CryptAcquireCertificatePrivateKey(IntPtr certificate, int flags, IntPtr parameters,
        out IntPtr key, IntPtr keySpec, IntPtr callerFree);

    [DllImport("ncrypt.dll")]
    private static extern int NCryptSignHash(IntPtr key, ref PaddingInfo padding, byte[] digest, int digestSize,
        byte[] signature, int capacity, out int size, int flags);

    public static byte[] Sign(X509Certificate2 certificate, byte[] digest)
    {
        // The certificate owns the cached handle. Both opening the key and signing must suppress provider UI.
        IntPtr key;
        if (!CryptAcquireCertificatePrivateKey(certificate.Handle, AcquireCached | AcquireSilent | AcquireOnlyNCrypt,
            IntPtr.Zero, out key, IntPtr.Zero, IntPtr.Zero))
            throw new CryptographicException(Marshal.GetLastWin32Error());

        // SignTool supplies a SHA-256 digest and expects a PKCS #1 signature.
        var padding = new PaddingInfo { Algorithm = "SHA256" };
        int size;
        int error = NCryptSignHash(key, ref padding, digest, digest.Length, null, 0, out size, PadPkcs1 | SignSilent);
        if (error != 0) throw new CryptographicException(error);
        var signature = new byte[size];
        error = NCryptSignHash(key, ref padding, digest, digest.Length,
            signature, size, out size, PadPkcs1 | SignSilent);
        GC.KeepAlive(certificate);
        if (error != 0) throw new CryptographicException(error);
        return signature;
    }
}
