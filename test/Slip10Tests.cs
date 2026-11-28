using Keysmith.Net.EC;
using Keysmith.Net.ED;
using Keysmith.Net.SLIP;

namespace Keysmith.Net.Tests;

public class Slip10Tests
{
    [Fact]
    public void DerivePath_Should_ReturnMasterKey_WhenRawPathIsEmpty()
    {
        byte[] seed = Convert.FromHexString("000102030405060708090a0b0c0d0e0f");
        var (expectedKey, expectedChainCode) = Slip10.DeriveMasterKey(Secp256k1.Instance, seed);

        var (key, chainCode) = Slip10.DerivePath(Secp256k1.Instance, seed, ReadOnlySpan<uint>.Empty);

        Assert.Equal(expectedKey, key);
        Assert.Equal(expectedChainCode, chainCode);
    }

    [Fact]
    public void DerivePath_Should_MatchRawPath_WhenPathExceedsStackallocThreshold()
    {
        byte[] seed = Convert.FromHexString("000102030405060708090a0b0c0d0e0f");
        uint[] rawPath = Enumerable.Range(0, 300).Select(i => (uint) i).ToArray();
        string path = $"m/{String.Join('/', rawPath)}";
        var (expectedKey, expectedChainCode) = Slip10.DerivePath(Secp256k1.Instance, seed, rawPath);

        var (key, chainCode) = Slip10.DerivePath(Secp256k1.Instance, seed, path);

        Assert.Equal(expectedKey, key);
        Assert.Equal(expectedChainCode, chainCode);
    }

    [Theory]
    [InlineData("")]
    [InlineData("n/44'/60'/0'/0/0")]
    [InlineData("m//")]
    [InlineData("m/invalid")]
    [InlineData("m/2147483648")]
    public void DerivePath_Should_ThrowArgumentException_WhenPathIsInvalid(string path)
    {
        byte[] seed = Convert.FromHexString("000102030405060708090a0b0c0d0e0f");

        _ = Assert.Throws<ArgumentException>("path", () => Slip10.DerivePath(Secp256k1.Instance, seed, path));
    }

    [Fact]
    public void TryDerivePath_Should_NotOverflowStack_WhenPathIsVeryLong()
    {
        byte[] seed = Convert.FromHexString("000102030405060708090a0b0c0d0e0f");
        string path = $"m{String.Concat(Enumerable.Repeat("/0", 3_000_000))}/invalid";
        byte[] key = new byte[32];
        byte[] chainCode = new byte[32];

        bool success = Slip10.TryDerivePath(Secp256k1.Instance, seed, key, chainCode, path);

        Assert.False(success);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(16)]
    [InlineData(31)]
    public void TryGetMasterKeyFromSeed_Should_Fail_WhenDestinationsOverlap(int chainCodeOffset)
    {
        byte[] seed = Convert.FromHexString("000102030405060708090a0b0c0d0e0f");
        byte[] buffer = new byte[64];

        bool success = Slip10.TryGetMasterKeyFromSeed(Secp256k1.Instance, seed,
            buffer.AsSpan(0, 32), buffer.AsSpan(chainCodeOffset, 32));

        Assert.False(success);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(16)]
    [InlineData(31)]
    public void TryDerivePath_Should_Fail_WhenDestinationsOverlap(int chainCodeOffset)
    {
        byte[] seed = Convert.FromHexString("000102030405060708090a0b0c0d0e0f");
        byte[] buffer = new byte[64];

        bool rawSuccess = Slip10.TryDerivePath(Secp256k1.Instance, seed,
            buffer.AsSpan(0, 32), buffer.AsSpan(chainCodeOffset, 32), 0u, 1u);
        bool stringSuccess = Slip10.TryDerivePath(Secp256k1.Instance, seed,
            buffer.AsSpan(0, 32), buffer.AsSpan(chainCodeOffset, 32), "m/0/1");

        Assert.False(rawSuccess);
        Assert.False(stringSuccess);
    }

    [Fact]
    public void TryDerivePath_Should_Succeed_WhenDestinationsAreAdjacent()
    {
        byte[] seed = Convert.FromHexString("000102030405060708090a0b0c0d0e0f");
        byte[] buffer = new byte[64];
        var (expectedKey, expectedChainCode) = Slip10.DerivePath(Secp256k1.Instance, seed, "m/0/1");

        bool success = Slip10.TryDerivePath(Secp256k1.Instance, seed,
            buffer.AsSpan(0, 32), buffer.AsSpan(32, 32), "m/0/1");

        Assert.True(success);
        Assert.Equal(expectedKey, buffer[..32]);
        Assert.Equal(expectedChainCode, buffer[32..]);
    }

    [Theory]
    [MemberData(nameof(Slip10TestVectors.Secp256k1), MemberType = typeof(Slip10TestVectors))]
    public void Secp256k1_Should_DeriveCorrectKeys_UsingTestVectors(Slip10TestVector testVector)
    {
        var (privateKey, chainCode) = Slip10.DerivePath(
            Secp256k1.Instance,
            testVector.Seed,
            testVector.DerivationPath
        );

        Span<byte> publicKey = stackalloc byte[Secp256k1.Instance.CompressedPublicKeyLength];
        Secp256k1.Instance.MakeCompressedPublicKey(privateKey, publicKey);

        Assert.Equal(
            testVector.ChainCode, chainCode
        );
        Assert.Equal(
            testVector.PrivateKey, privateKey
        );
        Assert.Equal(
            testVector.PublicKey, publicKey
        );
    }

    [Theory]
    [MemberData(nameof(Slip10TestVectors.ED25519), MemberType = typeof(Slip10TestVectors))]
    public void ED25519_Should_DeriveCorrectKeys_UsingTestVectors(Slip10TestVector testVector)
    {
        var (privateKey, chainCode) = Slip10.DerivePath(
            ED25519.Instance,
            testVector.Seed,
            testVector.DerivationPath
        );

        Span<byte> publicKey = stackalloc byte[ED25519.Instance.PublicKeyLength];
        ED25519.Instance.MakePublicKey(privateKey, publicKey);

        Assert.Equal(
            testVector.ChainCode, chainCode
        );
        Assert.Equal(
            testVector.PrivateKey, privateKey
        );
        Assert.Equal(
            testVector.PublicKey, publicKey
        );
    }
}
