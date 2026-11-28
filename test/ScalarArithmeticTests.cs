using Keysmith.Net.EC;
using System.Numerics;

namespace Keysmith.Net.Tests;

public class ScalarArithmeticTests
{
    public static readonly TheoryData<string> Moduli = new()
    {
        // secp256k1 n
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141",
        // nist256p1 (P-256) n
        "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",
        // Small odd modulus with a zero limb, exercises carries and borrows across limb boundaries
        "8000000000000000000000000000000000000000000000000000000000000001",
        // Single limb
        "FFFFFFFFFFFFFFC5",
        // Two limbs
        "00000000000000010000000000000000",
    };

    [Theory]
    [MemberData(nameof(Moduli))]
    public void TryAddMod_Should_MatchReference_ForEdgeCases(string modulusHex)
    {
        byte[] modulus = Convert.FromHexString(modulusHex);
        var n = ToNumber(modulus);
        var max = (BigInteger.One << (modulus.Length * 8)) - 1;

        BigInteger[] aValues = [0, 1, 2, n - 2, n - 1, n / 2, (n / 2) + 1, ulong.MaxValue % n, (BigInteger.One << 64) % n];
        BigInteger[] bValues = [0, 1, 2, n - 2, n - 1, n, n + 1, n / 2, (n / 2) + 1, max - 1, max, ulong.MaxValue % n, (BigInteger.One << 64) % n];

        foreach(var a in aValues.Where(x => x >= 0 && x < n))
        {
            foreach(var b in bValues.Where(x => x >= 0 && x <= max))
            {
                AssertAddMatchesReference(a, b, modulus);
            }

            // Results around the reduction boundary: a + b == n - 1, n, n + 1
            foreach(var b in new[] { n - a - 1, n - a, n - a + 1 }.Where(x => x >= 0 && x <= max))
            {
                AssertAddMatchesReference(a, b, modulus);
            }
        }
    }

    [Theory]
    [MemberData(nameof(Moduli))]
    public void TryAddMod_Should_MatchReference_ForRandomInputs(string modulusHex)
    {
        byte[] modulus = Convert.FromHexString(modulusHex);
        var n = ToNumber(modulus);
        var random = new Random(1337);
        byte[] buffer = new byte[modulus.Length];

        for(int i = 0; i < 20_000; i++)
        {
            var a = RandomBelow(random, buffer, n);

            // Mix uniformly random tweaks with tweaks that land right around the reduction boundary
            var b = i % 2 == 0
                ? RandomFullRange(random, buffer)
                : BigInteger.Max(0, n - a + random.Next(-2, 3));

            AssertAddMatchesReference(a, b, modulus);
        }
    }

    [Fact]
    public void TryAddMod_Should_ZeroDestination_OnFailure()
    {
        byte[] modulus = Secp256k1.Instance.NBytes.ToArray();
        byte[] destination = Enumerable.Repeat((byte) 0xAA, modulus.Length).ToArray();

        bool tweakTooLarge = ScalarArithmetic.TryAddMod(ToBytes(1, modulus.Length), modulus, modulus, destination);

        Assert.False(tweakTooLarge);
        Assert.All(destination, x => Assert.Equal(0, x));

        destination.AsSpan().Fill(0xAA);
        var n = ToNumber(modulus);
        bool resultZero = ScalarArithmetic.TryAddMod(ToBytes(1, modulus.Length), ToBytes(n - 1, modulus.Length), modulus, destination);

        Assert.False(resultZero);
        Assert.All(destination, x => Assert.Equal(0, x));
    }

    [Fact]
    public void TryAddMod_Should_SupportDestinationOverlappingInputs()
    {
        byte[] modulus = Secp256k1.Instance.NBytes.ToArray();
        var n = ToNumber(modulus);
        var a = n - 5;
        var b = n - 7;
        var expected = (a + b) % n;

        byte[] aliasA = ToBytes(a, modulus.Length);
        Assert.True(ScalarArithmetic.TryAddMod(aliasA, ToBytes(b, modulus.Length), modulus, aliasA));
        Assert.Equal(ToBytes(expected, modulus.Length), aliasA);

        byte[] aliasB = ToBytes(b, modulus.Length);
        Assert.True(ScalarArithmetic.TryAddMod(ToBytes(a, modulus.Length), aliasB, modulus, aliasB));
        Assert.Equal(ToBytes(expected, modulus.Length), aliasB);
    }

    [Theory]
    [MemberData(nameof(Moduli))]
    public void IsInRange_Should_MatchReference(string modulusHex)
    {
        byte[] modulus = Convert.FromHexString(modulusHex);
        var n = ToNumber(modulus);
        var max = (BigInteger.One << (modulus.Length * 8)) - 1;

        BigInteger[] values = [0, 1, 2, n - 2, n - 1, n, n + 1, max - 1, max, ulong.MaxValue, BigInteger.One << 64];

        foreach(var value in values.Where(x => x >= 0 && x <= max))
        {
            Assert.Equal(value > 0 && value < n, ScalarArithmetic.IsInRange(ToBytes(value, modulus.Length), modulus));
        }

        var random = new Random(42);
        byte[] buffer = new byte[modulus.Length];

        for(int i = 0; i < 20_000; i++)
        {
            var value = RandomFullRange(random, buffer);
            Assert.Equal(value > 0 && value < n, ScalarArithmetic.IsInRange(ToBytes(value, modulus.Length), modulus));
        }
    }

    [Fact]
    public void IsValidPrivateKey_Should_ValidateRangeAndLength()
    {
        var curve = Secp256k1.Instance;
        var n = curve.N;

        Assert.False(curve.IsValidPrivateKey(ToBytes(0, 32)));
        Assert.True(curve.IsValidPrivateKey(ToBytes(1, 32)));
        Assert.True(curve.IsValidPrivateKey(ToBytes(n - 1, 32)));
        Assert.False(curve.IsValidPrivateKey(ToBytes(n, 32)));
        Assert.False(curve.IsValidPrivateKey(ToBytes(n + 1, 32)));
        Assert.False(curve.IsValidPrivateKey(Enumerable.Repeat((byte) 0xFF, 32).ToArray()));

        Assert.False(curve.IsValidPrivateKey(new byte[31]));
        Assert.False(curve.IsValidPrivateKey(ToBytes(1, 33)));
        Assert.False(curve.IsValidPrivateKey(ReadOnlySpan<byte>.Empty));
    }

    private static void AssertAddMatchesReference(BigInteger a, BigInteger b, byte[] modulus)
    {
        var n = ToNumber(modulus);
        var expected = (a + b) % n;
        bool expectedValid = b < n && !expected.IsZero;

        byte[] destination = new byte[modulus.Length];
        bool isValid = ScalarArithmetic.TryAddMod(ToBytes(a, modulus.Length), ToBytes(b, modulus.Length), modulus, destination);

        Assert.True(expectedValid == isValid, $"Validity mismatch for a={a:X}, b={b:X}, n={n:X}");
        Assert.Equal(expectedValid ? ToBytes(expected, modulus.Length) : new byte[modulus.Length], destination);
    }

    // Reduction instead of rejection sampling: moduli far below 2^bits (e.g. 2^64 in 16 bytes) would need billions of attempts.
    // The slight modulo bias is irrelevant here.
    private static BigInteger RandomBelow(Random random, byte[] buffer, BigInteger n)
        => RandomFullRange(random, buffer) % n;

    private static BigInteger RandomFullRange(Random random, byte[] buffer)
    {
        random.NextBytes(buffer);

        // Bias towards 0x00 / 0xFF bytes to hit carry and borrow propagation
        for(int i = 0; i < buffer.Length; i++)
        {
            int roll = random.Next(8);
            if(roll == 0)
            {
                buffer[i] = 0x00;
            }
            else if(roll == 1)
            {
                buffer[i] = 0xFF;
            }
        }

        return ToNumber(buffer);
    }

    private static BigInteger ToNumber(ReadOnlySpan<byte> value)
        => new BigInteger(value, isUnsigned: true, isBigEndian: true);

    private static byte[] ToBytes(BigInteger value, int length)
    {
        byte[] result = new byte[length];
        int byteCount = value.GetByteCount(isUnsigned: true);
        _ = value.TryWriteBytes(result.AsSpan(length - byteCount), out _, isUnsigned: true, isBigEndian: true);
        return result;
    }
}
