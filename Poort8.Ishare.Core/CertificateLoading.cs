using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Poort8.Ishare.Core;

internal static class CertificateLoading
{
    public static X509Certificate2 LoadDer(byte[] data) => X509CertificateLoader.LoadCertificate(data);

    public static X509Certificate2 LoadFromConfiguration(byte[] data, string? password)
    {
        return X509Certificate2.GetCertContentType(data) switch
        {
            X509ContentType.Pkcs12 => X509CertificateLoader.LoadPkcs12(data, string.IsNullOrEmpty(password) ? null : password),
            X509ContentType.Cert => X509CertificateLoader.LoadCertificate(data),
            var contentType => throw new CryptographicException(
                $"Unsupported certificate content type '{contentType}'. Use a base64-encoded PKCS#12/PFX or DER-encoded X.509 certificate.")
        };
    }
}
