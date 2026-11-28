using System.Buffers.Binary;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Keysmith.Net.EC;

/// <summary>
/// Constant-time arithmetic on big-endian encoded scalars modulo a curve order.
/// </summary>
/// <remarks>
/// Execution time and memory access patterns only depend on the operand lengths, never on their values.
/// Values are processed in 64-bit limbs, so all operands must be a non-zero multiple of 8 bytes long.
/// </remarks>
internal static class ScalarArithmetic
{
    private const int LIMB_SIZE = sizeof(ulong);

    /// <summary>
    /// Checks if <c>0 &lt; value &lt; modulus</c>.
    /// </summary>
    public static bool IsInRange(ReadOnlySpan<byte> value, ReadOnlySpan<byte> modulus)
    {
        Debug.Assert(IsValidModulusLength(modulus));
        Debug.Assert(value.Length == modulus.Length);

        ulong borrow = 0;
        ulong nonZero = 0;

        for(int offset = modulus.Length - LIMB_SIZE; offset >= 0; offset -= LIMB_SIZE)
        {
            ulong x = BinaryPrimitives.ReadUInt64BigEndian(value[offset..]);
            ulong m = BinaryPrimitives.ReadUInt64BigEndian(modulus[offset..]);

            borrow = SubtractBorrow(x, m, borrow, out _);
            nonZero |= x;
        }

        // value - modulus borrows <=> value < modulus
        return (borrow & IsNonZero(nonZero)) == 1;
    }

    /// <summary>
    /// Computes <c>(a + b) mod modulus</c> and writes it to <paramref name="destination"/>.
    /// Fails if <c>b &gt;= modulus</c> or the result is 0, in which case <paramref name="destination"/> is zeroed.
    /// </summary>
    /// <remarks>
    /// <paramref name="a"/> must be in the range <c>[0, modulus)</c>, which is not checked.
    /// <paramref name="destination"/> may overlap with <paramref name="a"/> or <paramref name="b"/>.
    /// </remarks>
    public static bool TryAddMod(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b, ReadOnlySpan<byte> modulus, Span<byte> destination)
    {
        Debug.Assert(IsValidModulusLength(modulus));
        Debug.Assert(a.Length == modulus.Length && b.Length == modulus.Length && destination.Length == modulus.Length);

        Span<ulong> sum = stackalloc ulong[modulus.Length / LIMB_SIZE];

        try
        {
            ulong carry = 0;
            ulong borrowB = 0;
            ulong borrowSum = 0;

            // Single pass from the least significant limb: sum = a + b, b - modulus and sum - modulus.
            // Each limb is fully read before destination is written, which makes overlapping buffers safe.
            for(int i = sum.Length - 1; i >= 0; i--)
            {
                int offset = i * LIMB_SIZE;
                ulong x = BinaryPrimitives.ReadUInt64BigEndian(a[offset..]);
                ulong y = BinaryPrimitives.ReadUInt64BigEndian(b[offset..]);
                ulong m = BinaryPrimitives.ReadUInt64BigEndian(modulus[offset..]);

                carry = AddCarry(x, y, carry, out ulong s);
                borrowB = SubtractBorrow(y, m, borrowB, out _);
                borrowSum = SubtractBorrow(s, m, borrowSum, out ulong d);

                sum[i] = s;
                BinaryPrimitives.WriteUInt64BigEndian(destination[offset..], d);
            }

            // a, b < modulus => sum < 2 * modulus, so a single conditional subtraction fully reduces.
            // Keep sum (instead of sum - modulus) only if the addition did not overflow and sum < modulus.
            ulong keepSumMask = 0UL - (borrowSum & ~carry & 1UL);
            ulong nonZero = 0;

            for(int i = 0; i < sum.Length; i++)
            {
                int offset = i * LIMB_SIZE;
                ulong d = BinaryPrimitives.ReadUInt64BigEndian(destination[offset..]);
                ulong r = (sum[i] & keepSumMask) | (d & ~keepSumMask);

                nonZero |= r;
                BinaryPrimitives.WriteUInt64BigEndian(destination[offset..], r);
            }

            // b - modulus borrows <=> b < modulus
            bool isValid = (borrowB & IsNonZero(nonZero)) == 1;

            if(!isValid)
            {
                CryptographicOperations.ZeroMemory(destination);
            }

            return isValid;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(sum));
        }
    }

    /// <summary>
    /// Computes <c>x + y + carryIn</c>, returning the carry out (0 or 1).
    /// </summary>
    private static ulong AddCarry(ulong x, ulong y, ulong carryIn, out ulong sum)
    {
        sum = x + y + carryIn;
        return ((x & y) | ((x | y) & ~sum)) >> 63;
    }

    /// <summary>
    /// Computes <c>x - y - borrowIn</c>, returning the borrow out (0 or 1).
    /// </summary>
    private static ulong SubtractBorrow(ulong x, ulong y, ulong borrowIn, out ulong difference)
    {
        difference = x - y - borrowIn;
        return ((~x & y) | (~(x ^ y) & difference)) >> 63;
    }

    /// <summary>
    /// Returns 1 if <paramref name="value"/> is non-zero, otherwise 0.
    /// </summary>
    private static ulong IsNonZero(ulong value)
        => (value | (0UL - value)) >> 63;

    private static bool IsValidModulusLength(ReadOnlySpan<byte> modulus)
        => modulus.Length != 0 && modulus.Length % LIMB_SIZE == 0;
}
