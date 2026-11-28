using Keysmith.Net.EC;
using Keysmith.Net.ED;
using Keysmith.Net.SLIP;

namespace Keysmith.Net.Tests;

public class Slip10Tests
{
    [Fact]
    public void DerivePath_Should_ReturnMasterKey_WhenPathIsRoot()
    {
        byte[] seed = Convert.FromHexString("000102030405060708090a0b0c0d0e0f");
        var (expectedKey, expectedChainCode) = Slip10.DeriveMasterKey(Secp256k1.Instance, seed);

        var (key, chainCode) = Slip10.DerivePath(Secp256k1.Instance, seed, "m");

        Assert.Equal(expectedKey, key);
        Assert.Equal(expectedChainCode, chainCode);
    }

    [Fact]
    public void TryDerivePath_Should_MatchDerivePath_WhenPathExceedsStackallocThreshold()
    {
        byte[] seed = Convert.FromHexString("000102030405060708090a0b0c0d0e0f");
        string path = $"m/{String.Join('/', Enumerable.Range(0, 300))}";
        var (expectedKey, expectedChainCode) = Slip10.DerivePath(Secp256k1.Instance, seed, path);
        byte[] key = new byte[32];
        byte[] chainCode = new byte[32];

        bool success = Slip10.TryDerivePath(Secp256k1.Instance, seed, key, chainCode, path);

        Assert.True(success);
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

        _ = Assert.Throws<ArgumentException>(nameof(path), () => Slip10.DerivePath(Secp256k1.Instance, seed, path));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(15)]
    [InlineData(65)]
    public void DeriveMasterKey_Should_ThrowArgumentException_WhenSeedLengthIsInvalid(int seedLength)
    {
        byte[] seed = new byte[seedLength];

        _ = Assert.Throws<ArgumentException>("seed", () => Slip10.DeriveMasterKey(Secp256k1.Instance, seed));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(15)]
    [InlineData(65)]
    public void DerivePath_Should_ThrowArgumentException_WhenSeedLengthIsInvalid(int seedLength)
    {
        byte[] seed = new byte[seedLength];

        _ = Assert.Throws<ArgumentException>("seed", () => Slip10.DerivePath(Secp256k1.Instance, seed, "m/0"));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(15)]
    [InlineData(65)]
    public void TryGetMasterKeyFromSeed_Should_Fail_WhenSeedLengthIsInvalid(int seedLength)
    {
        byte[] seed = new byte[seedLength];
        byte[] key = new byte[32];
        byte[] chainCode = new byte[32];

        bool success = Slip10.TryGetMasterKeyFromSeed(Secp256k1.Instance, seed, key, chainCode);

        Assert.False(success);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(15)]
    [InlineData(65)]
    public void TryDerivePath_Should_Fail_WhenSeedLengthIsInvalid(int seedLength)
    {
        byte[] seed = new byte[seedLength];
        byte[] key = new byte[32];
        byte[] chainCode = new byte[32];

        bool success = Slip10.TryDerivePath(ED25519.Instance, seed, key, chainCode, "m/0'");

        Assert.False(success);
    }

    [Theory]
    [InlineData(16)]
    [InlineData(32)]
    [InlineData(64)]
    public void TryGetMasterKeyFromSeed_Should_Succeed_WhenSeedLengthIsValid(int seedLength)
    {
        byte[] seed = new byte[seedLength];
        byte[] key = new byte[32];
        byte[] chainCode = new byte[32];

        bool success = Slip10.TryGetMasterKeyFromSeed(Secp256k1.Instance, seed, key, chainCode);

        Assert.True(success);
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

        bool success = Slip10.TryDerivePath(Secp256k1.Instance, seed,
            buffer.AsSpan(0, 32), buffer.AsSpan(chainCodeOffset, 32), "m/0/1");

        Assert.False(success);
    }

    [Fact]
    public void TryGetMasterKeyFromSeed_Should_ThrowArgumentNullException_WhenCurveIsNull()
    {
        byte[] seed = Convert.FromHexString("000102030405060708090a0b0c0d0e0f");
        byte[] key = new byte[32];
        byte[] chainCode = new byte[32];

        _ = Assert.Throws<ArgumentNullException>("curve", () => Slip10.TryGetMasterKeyFromSeed(null!, seed, key, chainCode));
    }

    [Fact]
    public void TryDerivePath_Should_ThrowArgumentNullException_WhenCurveIsNull()
    {
        byte[] seed = Convert.FromHexString("000102030405060708090a0b0c0d0e0f");
        byte[] key = new byte[32];
        byte[] chainCode = new byte[32];

        _ = Assert.Throws<ArgumentNullException>("curve", () => Slip10.TryDerivePath(null!, seed, key, chainCode, "m/0"));
    }

    [Fact]
    public void IsSupportedPath_Should_ThrowArgumentNullException_WhenCurveIsNull()
        => Assert.Throws<ArgumentNullException>("curve", static () => Slip10.IsSupportedPath(null!, "m/0"));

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
    public void Secp256k1_Should_DeriveCorrectKeys_UsingTestVectors(string seed, string derivationPath, string chainCode, string privateKey, string publicKey)
    {
        var (derivedKey, derivedChainCode) = Slip10.DerivePath(Secp256k1.Instance, Convert.FromHexString(seed), derivationPath);

        byte[] derivedPublicKey = new byte[Secp256k1.Instance.CompressedPublicKeyLength];
        Secp256k1.Instance.MakeCompressedPublicKey(derivedKey, derivedPublicKey);

        Assert.Equal(Convert.FromHexString(chainCode), derivedChainCode);
        Assert.Equal(Convert.FromHexString(privateKey), derivedKey);
        Assert.Equal(Convert.FromHexString(publicKey), derivedPublicKey);
    }

    [Theory]
    [MemberData(nameof(Slip10TestVectors.ED25519), MemberType = typeof(Slip10TestVectors))]
    public void ED25519_Should_DeriveCorrectKeys_UsingTestVectors(string seed, string derivationPath, string chainCode, string privateKey, string publicKey)
    {
        var (derivedKey, derivedChainCode) = Slip10.DerivePath(ED25519.Instance, Convert.FromHexString(seed), derivationPath);

        byte[] derivedPublicKey = new byte[ED25519.Instance.PublicKeyLength];
        ED25519.Instance.MakePublicKey(derivedKey, derivedPublicKey);

        Assert.Equal(Convert.FromHexString(chainCode), derivedChainCode);
        Assert.Equal(Convert.FromHexString(privateKey), derivedKey);
        Assert.Equal(Convert.FromHexString(publicKey), derivedPublicKey);
    }
}
