using Keysmith.Net.EC;

namespace Keysmith.Net.Tests;

public class Secp256k1Tests
{
    // privateKey, compressedPublicKey, uncompressedPublicKey. Public keys cross-checked against OpenSSL.
    public static readonly TheoryData<string, string, string> KeyVectors = new()
    {
        {
            "0000000000000000000000000000000000000000000000000000000000000001",
            "0279BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798",
            "0479BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8"
        },
        {
            "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318",
            "024E3B81AF9C2234CAD09D679CE6035ED1392347CE64CE405F5DCD36228A25DE6E",
            "044E3B81AF9C2234CAD09D679CE6035ED1392347CE64CE405F5DCD36228A25DE6E47FD35C4215D1EDF53E6F83DE344615CE719BDB0FD878F6ED76F06DD277956DE"
        },
        {
            "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
            "038318535B54105D4A7AAE60C08FC45F9687181B4FDFC625BD1A753FA7397FED75",
            "048318535B54105D4A7AAE60C08FC45F9687181B4FDFC625BD1A753FA7397FED753547F11CA8696646F2F3ACB08E31016AFAC23E630C5D11F59F61FEF57B0D2AA5"
        },
    };

    // privateKey, messageHash, r ‖ s, recoveryId. RFC 6979 deterministic signatures from well known Ethereum vectors.
    public static readonly TheoryData<string, string, string, byte> SignatureVectors = new()
    {
        // web3.js accounts.sign("Some data", key)
        {
            "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318",
            "1da44b586eb0729ff70a73c326926f6ed5a25f5b056e7f47fbc6e58d86871655",
            "b91467e570a6466aa9e9876cbcd013baba02900b8979d43fe208a4a4f339f5fd6007e74cd82e037b800186422fc2da167c747ef045e5d18a5f5d4300f8e1a029",
            1
        },
        // EIP-155 example transaction
        {
            "4646464646464646464646464646464646464646464646464646464646464646",
            "daf5a779ae972f972197303d7b574746c7ef83eadac0f2791ad23db92e4c8e53",
            "28ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa63627667cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83",
            0
        },
    };

    // privateKey, messageHash
    public static readonly TheoryData<string, string> SigningInputs = new()
    {
        { "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318", "1da44b586eb0729ff70a73c326926f6ed5a25f5b056e7f47fbc6e58d86871655" },
        { "4646464646464646464646464646464646464646464646464646464646464646", "daf5a779ae972f972197303d7b574746c7ef83eadac0f2791ad23db92e4c8e53" },
    };

    // zero, n, n + 1, 2^256 - 1
    public static readonly TheoryData<string> OutOfRangePrivateKeys =
    [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141",
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364142",
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
    ];

    private static readonly Secp256k1 _curve = Secp256k1.Instance;

    [Fact]
    public void Lengths_Should_MatchStandardEncodings()
    {
        Assert.Equal(33, _curve.CompressedPublicKeyLength);
        Assert.Equal(65, _curve.UncompressedPublicKeyLength);
        Assert.Equal(64, _curve.NonRecoverableSignatureLength);
        Assert.Equal(65, _curve.RecoverableSignatureLength);
        Assert.Equal(32, _curve.MessageHashLength);
    }

    [Theory]
    [MemberData(nameof(KeyVectors))]
    public void MakePublicKey_Should_ProduceSec1Encodings(string privateKey, string compressedPublicKey, string uncompressedPublicKey)
    {
        var (compressed, uncompressed) = MakePublicKeys(Convert.FromHexString(privateKey));

        Assert.Equal(Convert.FromHexString(compressedPublicKey), compressed);
        Assert.Equal(Convert.FromHexString(uncompressedPublicKey), uncompressed);
    }

    [Theory]
    [MemberData(nameof(SignatureVectors))]
    public void Sign_Should_ProduceCompactSignatures(string privateKey, string messageHash, string signature, byte recoveryId)
    {
        byte[] key = Convert.FromHexString(privateKey);
        byte[] hash = Convert.FromHexString(messageHash);
        byte[] expected = Convert.FromHexString(signature);

        byte[] nonRecoverable = new byte[_curve.NonRecoverableSignatureLength];
        _curve.Sign(key, hash, nonRecoverable);
        byte[] recoverable = new byte[_curve.RecoverableSignatureLength];
        _curve.SignRecoverable(key, hash, recoverable);

        Assert.Equal(expected, nonRecoverable);
        Assert.Equal(expected, recoverable[..64]);
        Assert.Equal(recoveryId, recoverable[64]);
    }

    [Theory]
    [MemberData(nameof(SigningInputs))]
    public void Verify_Should_AcceptOwnSignatures_WithBothPublicKeyEncodings(string privateKeyHex, string messageHash)
    {
        byte[] privateKey = Convert.FromHexString(privateKeyHex);
        byte[] hash = Convert.FromHexString(messageHash);
        var (compressed, uncompressed) = MakePublicKeys(privateKey);

        byte[] signature = new byte[_curve.NonRecoverableSignatureLength];
        _curve.Sign(privateKey, hash, signature);
        byte[] recoverableSignature = new byte[_curve.RecoverableSignatureLength];
        _curve.SignRecoverable(privateKey, hash, recoverableSignature);

        Assert.True(_curve.Verify(compressed, hash, signature));
        Assert.True(_curve.Verify(uncompressed, hash, signature));
        Assert.True(_curve.Verify(compressed, hash, recoverableSignature.AsSpan(..64)));
    }

    [Theory]
    [MemberData(nameof(SigningInputs))]
    public void Verify_Should_RejectInvalidSignatures(string privateKeyHex, string messageHash)
    {
        byte[] privateKey = Convert.FromHexString(privateKeyHex);
        byte[] hash = Convert.FromHexString(messageHash);
        var (compressed, uncompressed) = MakePublicKeys(privateKey);

        byte[] signature = new byte[_curve.NonRecoverableSignatureLength];
        _curve.Sign(privateKey, hash, signature);

        byte[] otherHash = (byte[]) hash.Clone();
        otherHash[0] ^= 1;
        Assert.False(_curve.Verify(compressed, otherHash, signature));

        byte[] tamperedSignature = (byte[]) signature.Clone();
        tamperedSignature[10] ^= 1;
        Assert.False(_curve.Verify(uncompressed, hash, tamperedSignature));

        var (otherPublicKey, _) = MakePublicKeys(Convert.FromHexString("0000000000000000000000000000000000000000000000000000000000000001"));
        Assert.False(_curve.Verify(otherPublicKey, hash, signature));

        byte[] invalidPoint = (byte[]) compressed.Clone();
        invalidPoint[0] = 0x05;
        Assert.False(_curve.Verify(invalidPoint, hash, signature));
    }

    [Fact]
    public void Verify_Should_Throw_OnInvalidLengths()
    {
        byte[] hash = new byte[32];
        byte[] signature = new byte[64];

        _ = Assert.Throws<ArgumentException>(() => _curve.Verify(new byte[64], hash, signature));
        _ = Assert.Throws<ArgumentException>(() => _curve.Verify(new byte[33], new byte[31], signature));
        _ = Assert.Throws<ArgumentException>(() => _curve.Verify(new byte[33], hash, new byte[65]));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(31)]
    [InlineData(33)]
    [InlineData(64)]
    [InlineData(100)]
    public void Sign_Should_Throw_OnInvalidHashLength(int hashLength)
    {
        byte[] privateKey = Convert.FromHexString("4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318");
        byte[] hash = new byte[hashLength];

        var nonRecoverable = Assert.Throws<ArgumentException>(() => _curve.Sign(privateKey, hash, new byte[_curve.NonRecoverableSignatureLength]));
        var recoverable = Assert.Throws<ArgumentException>(() => _curve.SignRecoverable(privateKey, hash, new byte[_curve.RecoverableSignatureLength]));

        Assert.Equal("hash", nonRecoverable.ParamName);
        Assert.Equal("hash", recoverable.ParamName);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(31)]
    [InlineData(33)]
    [InlineData(64)]
    public void Sign_Should_Throw_OnInvalidPrivateKeyLength(int privateKeyLength)
    {
        byte[] privateKey = new byte[privateKeyLength];
        privateKey.AsSpan().Fill(1);
        byte[] hash = new byte[_curve.MessageHashLength];

        var nonRecoverable = Assert.Throws<ArgumentException>(() => _curve.Sign(privateKey, hash, new byte[_curve.NonRecoverableSignatureLength]));
        var recoverable = Assert.Throws<ArgumentException>(() => _curve.SignRecoverable(privateKey, hash, new byte[_curve.RecoverableSignatureLength]));

        Assert.Equal("privateKey", nonRecoverable.ParamName);
        Assert.Equal("privateKey", recoverable.ParamName);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(31)]
    [InlineData(33)]
    [InlineData(64)]
    public void MakePublicKey_Should_Throw_OnInvalidPrivateKeyLength(int privateKeyLength)
    {
        byte[] privateKey = new byte[privateKeyLength];
        privateKey.AsSpan().Fill(1);

        var compressed = Assert.Throws<ArgumentException>(() => _curve.MakeCompressedPublicKey(privateKey, new byte[_curve.CompressedPublicKeyLength]));
        var uncompressed = Assert.Throws<ArgumentException>(() => _curve.MakeUncompressedPublicKey(privateKey, new byte[_curve.UncompressedPublicKeyLength]));

        Assert.Equal("privateKey", compressed.ParamName);
        Assert.Equal("privateKey", uncompressed.ParamName);
    }

    [Theory]
    [MemberData(nameof(OutOfRangePrivateKeys))]
    public void Sign_Should_ThrowArgumentException_OnOutOfRangePrivateKey(string privateKeyHex)
    {
        byte[] privateKey = Convert.FromHexString(privateKeyHex);
        byte[] hash = new byte[_curve.MessageHashLength];

        var nonRecoverable = Assert.Throws<ArgumentException>(() => _curve.Sign(privateKey, hash, new byte[_curve.NonRecoverableSignatureLength]));
        var recoverable = Assert.Throws<ArgumentException>(() => _curve.SignRecoverable(privateKey, hash, new byte[_curve.RecoverableSignatureLength]));

        Assert.Equal("privateKey", nonRecoverable.ParamName);
        Assert.Equal("privateKey", recoverable.ParamName);
    }

    [Theory]
    [MemberData(nameof(OutOfRangePrivateKeys))]
    public void MakePublicKey_Should_ThrowArgumentException_OnOutOfRangePrivateKey(string privateKeyHex)
    {
        byte[] privateKey = Convert.FromHexString(privateKeyHex);

        var compressed = Assert.Throws<ArgumentException>(() => _curve.MakeCompressedPublicKey(privateKey, new byte[_curve.CompressedPublicKeyLength]));
        var uncompressed = Assert.Throws<ArgumentException>(() => _curve.MakeUncompressedPublicKey(privateKey, new byte[_curve.UncompressedPublicKeyLength]));

        Assert.Equal("privateKey", compressed.ParamName);
        Assert.Equal("privateKey", uncompressed.ParamName);
    }

    private static (byte[] Compressed, byte[] Uncompressed) MakePublicKeys(byte[] privateKey)
    {
        byte[] compressed = new byte[_curve.CompressedPublicKeyLength];
        byte[] uncompressed = new byte[_curve.UncompressedPublicKeyLength];
        _curve.MakeCompressedPublicKey(privateKey, compressed);
        _curve.MakeUncompressedPublicKey(privateKey, uncompressed);
        return (compressed, uncompressed);
    }
}
