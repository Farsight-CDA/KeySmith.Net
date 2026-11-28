using Keysmith.Net.ED;

namespace Keysmith.Net.Tests;

public class ED25519Tests
{
    private static readonly ED25519 _curve = ED25519.Instance;

    private static readonly byte[] _privateKey = Convert.FromHexString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    private static readonly byte[] _message = "Keysmith.Net"u8.ToArray();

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
        byte[] malformedPublicKey = Enumerable.Repeat((byte) 0xFF, _curve.PublicKeyLength).ToArray();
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

    private static (byte[] PublicKey, byte[] Signature) SignMessage()
    {
        byte[] publicKey = new byte[_curve.PublicKeyLength];
        _curve.MakePublicKey(_privateKey, publicKey);
        byte[] signature = new byte[_curve.SignatureLength];
        _curve.Sign(_privateKey, _message, signature);
        return (publicKey, signature);
    }
}
