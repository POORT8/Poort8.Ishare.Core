using FluentAssertions;
using Microsoft.Extensions.Logging.Abstractions;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Poort8.Ishare.Core.Tests;

public class CertificateLoadingTests
{
    private const string TestPassword = "test";

    private static readonly X509Certificate2 ServiceProviderCertificate =
        X509CertificateLoader.LoadPkcs12FromFile("test.serviceprovider.pfx", TestPassword, X509KeyStorageFlags.Exportable);
    private static readonly X509Certificate2 RootCertificate =
        X509CertificateLoader.LoadPkcs12FromFile("test.root.pfx", TestPassword, X509KeyStorageFlags.Exportable);

    [Fact]
    public void CertificateAsPfxWithPasswordLoadsWithPrivateKey()
    {
        var options = Fixtures.GetCertificateTestOptions();
        options.Value.Certificate = Convert.ToBase64String(ServiceProviderCertificate.Export(X509ContentType.Pfx, TestPassword));
        options.Value.CertificatePassword = TestPassword;

        var certificate = new CertificateProvider(NullLogger<CertificateProvider>.Instance, options).GetSigningCertificate();

        certificate.Subject.Should().Be("CN=test.serviceprovider");
        certificate.HasPrivateKey.Should().BeTrue();
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void CertificateAsPfxWithoutPasswordLoadsWithPrivateKey(string? password)
    {
        var options = Fixtures.GetCertificateTestOptions();
        options.Value.Certificate = Convert.ToBase64String(ServiceProviderCertificate.Export(X509ContentType.Pfx));
        options.Value.CertificatePassword = password;

        var certificate = new CertificateProvider(NullLogger<CertificateProvider>.Instance, options).GetSigningCertificate();

        certificate.Subject.Should().Be("CN=test.serviceprovider");
        certificate.HasPrivateKey.Should().BeTrue();
    }

    [Theory]
    [InlineData(null)]
    [InlineData(TestPassword)]
    public void CertificateAsDerLoadsWithOrWithoutPassword(string? password)
    {
        var options = Fixtures.GetCertificateTestOptions();
        options.Value.Certificate = Convert.ToBase64String(ServiceProviderCertificate.RawData);
        options.Value.CertificatePassword = password;

        var certificate = new CertificateProvider(NullLogger<CertificateProvider>.Instance, options).GetSigningCertificate();

        certificate.Subject.Should().Be("CN=test.serviceprovider");
        certificate.HasPrivateKey.Should().BeFalse();
    }

    [Theory]
    [InlineData(null)]
    [InlineData(TestPassword)]
    public void CertificateChainAsDerLoadsWithOrWithoutPassword(string? password)
    {
        var options = Fixtures.GetCertificateTestOptions();
        options.Value.CertificateChain = Convert.ToBase64String(RootCertificate.RawData);
        options.Value.CertificateChainPassword = password;

        var chain = new CertificateProvider(NullLogger<CertificateProvider>.Instance, options).GetChain();

        chain.ChainElements.Count.Should().Be(2);
        chain.ChainElements[1].Certificate.Subject.Should().Be("CN=test.root");
    }

    [Fact]
    public void CertificateChainAsPfxWithPasswordLoads()
    {
        var options = Fixtures.GetCertificateTestOptions();
        options.Value.CertificateChain = Convert.ToBase64String(RootCertificate.Export(X509ContentType.Pfx, TestPassword));
        options.Value.CertificateChainPassword = TestPassword;

        var chain = new CertificateProvider(NullLogger<CertificateProvider>.Instance, options).GetChain();

        chain.ChainElements.Count.Should().Be(2);
        chain.ChainElements[1].Certificate.Subject.Should().Be("CN=test.root");
    }

    [Fact]
    public void CertificateChainWithMultipleEntriesLoadsAll()
    {
        var options = Fixtures.GetCertificateTestOptions();
        options.Value.CertificateChain = string.Join(',',
            Convert.ToBase64String(RootCertificate.RawData),
            Convert.ToBase64String(ServiceProviderCertificate.RawData));

        var chain = new CertificateProvider(NullLogger<CertificateProvider>.Instance, options).GetChain();

        chain.ChainElements.Count.Should().Be(2);
        chain.ChainElements[1].Certificate.Subject.Should().Be("CN=test.root");
    }

    [Fact]
    public void CertificateAsPfxWithWrongPasswordThrows()
    {
        var options = Fixtures.GetCertificateTestOptions();
        options.Value.Certificate = Convert.ToBase64String(ServiceProviderCertificate.Export(X509ContentType.Pfx, TestPassword));
        options.Value.CertificatePassword = "wrong";

        FluentActions.Invoking(() => new CertificateProvider(NullLogger<CertificateProvider>.Instance, options))
            .Should().Throw<CryptographicException>();
    }

    [Fact]
    public void CertificateWithUnsupportedContentThrowsCryptographicException()
    {
        var options = Fixtures.GetCertificateTestOptions();
        options.Value.Certificate = Convert.ToBase64String("not a certificate"u8.ToArray());

        FluentActions.Invoking(() => new CertificateProvider(NullLogger<CertificateProvider>.Instance, options))
            .Should().Throw<CryptographicException>();
    }

    [Fact]
    public void Sha256ThumbprintFormatIsUnchanged()
    {
        // The pre-3.0 implementation, kept as the reference for the thumbprint format.
#pragma warning disable CA1872
        var expected = BitConverter.ToString(SHA256.HashData(RootCertificate.RawData)).Replace("-", string.Empty);
#pragma warning restore CA1872

        CertificateProvider.GetSha256Thumbprint(RootCertificate).Should().Be(expected);
    }
}
