using Keysmith.Net.ED;

namespace Keysmith.Net.Tests;

public class ED25519Tests
{
    private static readonly ED25519 _curve = ED25519.Instance;

    private static readonly byte[] _privateKey = Convert.FromHexString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    private static readonly byte[] _message = "Keysmith.Net"u8.ToArray();

    // RFC 8032 section 7.1, TEST 1 and TEST 2
    [Theory]
    [InlineData(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )]
    [InlineData(
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
    )]
    public void Should_Match_RFC8032_Vectors(string privateKeyHex, string publicKeyHex, string messageHex, string signatureHex)
    {
        byte[] privateKey = Convert.FromHexString(privateKeyHex);
        byte[] expectedPublicKey = Convert.FromHexString(publicKeyHex);
        byte[] message = Convert.FromHexString(messageHex);
        byte[] expectedSignature = Convert.FromHexString(signatureHex);

        byte[] publicKey = new byte[_curve.PublicKeyLength];
        _curve.MakePublicKey(privateKey, publicKey);
        Assert.Equal(expectedPublicKey, publicKey);

        byte[] signature = new byte[_curve.SignatureLength];
        _curve.Sign(privateKey, message, signature);
        Assert.Equal(expectedSignature, signature);

        Assert.True(_curve.Verify(publicKey, message, signature));
    }

    [Fact]
    public void Verify_Should_AcceptOwnSignatures()
    {
        var (publicKey, signature) = SignMessage();

        Assert.True(_curve.Verify(publicKey, _message, signature));
    }

    [Fact]
    public void Verify_Should_RejectInvalidSignatures()
    {
        var (publicKey, signature) = SignMessage();

        byte[] otherMessage = (byte[]) _message.Clone();
        otherMessage[0] ^= 1;
        Assert.False(_curve.Verify(publicKey, otherMessage, signature));

        byte[] tamperedSignature = (byte[]) signature.Clone();
        tamperedSignature[10] ^= 1;
        Assert.False(_curve.Verify(publicKey, _message, tamperedSignature));
    }

    [Fact]
    public void Verify_Should_ReturnFalse_OnMalformedPublicKey()
    {
        var (_, signature) = SignMessage();

        // Non-canonical encoding (y >= p), not a valid point encoding
        byte[] malformedPublicKey = [.. Enumerable.Repeat((byte) 0xFF, _curve.PublicKeyLength)];
        Assert.False(_curve.Verify(malformedPublicKey, _message, signature));
    }

    [Fact]
    public void Verify_Should_Throw_OnInvalidLengths()
    {
        var (publicKey, signature) = SignMessage();

        _ = Assert.Throws<ArgumentException>(() => _curve.Verify(new byte[_curve.PublicKeyLength - 1], _message, signature));
        _ = Assert.Throws<ArgumentException>(() => _curve.Verify(new byte[_curve.PublicKeyLength + 1], _message, signature));
        _ = Assert.Throws<ArgumentException>(() => _curve.Verify(publicKey, _message, new byte[_curve.SignatureLength - 1]));
        _ = Assert.Throws<ArgumentException>(() => _curve.Verify(publicKey, _message, new byte[_curve.SignatureLength + 1]));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(31)]
    [InlineData(33)]
    [InlineData(64)]
    public void MakePublicKey_Should_Throw_OnInvalidPrivateKeyLength(int privateKeyLength)
    {
        byte[] privateKey = new byte[privateKeyLength];

        _ = Assert.Throws<ArgumentException>("privateKey", () => _curve.MakePublicKey(privateKey, new byte[_curve.PublicKeyLength]));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(31)]
    [InlineData(33)]
    public void MakePublicKey_Should_Throw_OnInvalidDestinationLength(int destinationLength)
        => Assert.Throws<ArgumentException>("destination", () => _curve.MakePublicKey(_privateKey, new byte[destinationLength]));

    [Fact]
    public void MakePublicKey_Should_AcceptAllZeroPrivateKey()
    {
        byte[] publicKey = new byte[_curve.PublicKeyLength];

        _curve.MakePublicKey(new byte[_curve.PrivateKeyLength], publicKey);

        Assert.NotEqual(new byte[_curve.PublicKeyLength], publicKey);
    }

    private static (byte[] PublicKey, byte[] Signature) SignMessage()
    {
        byte[] publicKey = new byte[_curve.PublicKeyLength];
        _curve.MakePublicKey(_privateKey, publicKey);
        byte[] signature = new byte[_curve.SignatureLength];
        _curve.Sign(_privateKey, _message, signature);
        return (publicKey, signature);
    }
}
