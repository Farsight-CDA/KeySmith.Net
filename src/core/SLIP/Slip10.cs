using Keysmith.Net.BIP;
using Keysmith.Net.EC;

namespace Keysmith.Net.SLIP;

/// <summary>
/// Implementation of SLIP10 following this spec
/// <see href="https://github.com/satoshilabs/slips/blob/master/slip-0010.md"/>
/// </summary>
public static class Slip10
{
    // SLIP-10 uses the right half of the HMAC-SHA512 digest as the chain code.
    private const int CHAIN_CODE_LENGTH = 32;

    /// <summary>
    /// Offset above which elements in a derivation path are considered hardened.
    /// </summary>
    public const uint HARDENED_OFFSET = 2147483648u;

    /// <summary>
    /// Maximum number of path segments buffered on the stack. Longer paths use a heap-allocated buffer.
    /// </summary>
    private const int MAX_STACKALLOC_PATH_LENGTH = 256;

    /// <summary>
    /// Minimum seed length in bytes (128 bits) as required by BIP32.
    /// </summary>
    public const int MIN_SEED_LENGTH = 16;

    /// <summary>
    /// Maximum seed length in bytes (512 bits) as required by BIP32.
    /// </summary>
    public const int MAX_SEED_LENGTH = 64;

    /// <summary>
    /// Checks whether the given seed has a length between <see cref="MIN_SEED_LENGTH"/> and <see cref="MAX_SEED_LENGTH"/> bytes.
    /// </summary>
    /// <param name="seed">Seed to check</param>
    /// <returns>True if the seed length is valid, false if not</returns>
    public static bool IsValidSeedLength(ReadOnlySpan<byte> seed)
        => seed.Length is >= MIN_SEED_LENGTH and <= MAX_SEED_LENGTH;

    /// <summary>
    /// Derives the master private key based on a seed.
    /// Implements <see href="https://github.com/satoshilabs/slips/blob/master/slip-0010.md#master-key-generation"/>.
    /// </summary>
    /// <param name="curve">Elliptic Curve to use</param>
    /// <param name="seed">Seed to base the derivation on</param>
    /// <returns>Tuple of derived master key and the corresponding chain code</returns>
    /// <exception cref="ArgumentNullException">The curve is null.</exception>
    /// <exception cref="ArgumentException"><paramref name="seed"/> is not between <see cref="MIN_SEED_LENGTH"/> and <see cref="MAX_SEED_LENGTH"/> bytes long.</exception>
    public static (byte[] Key, byte[] ChainCode) DeriveMasterKey(ECCurve curve, ReadOnlySpan<byte> seed)
    {
        ArgumentNullException.ThrowIfNull(curve, nameof(curve));
        if(!IsValidSeedLength(seed))
        {
            throw new ArgumentException($"Invalid seed length, has to be between {MIN_SEED_LENGTH} and {MAX_SEED_LENGTH} bytes", nameof(seed));
        }

        byte[] key = new byte[curve.PrivateKeyLength];
        byte[] chainCode = new byte[CHAIN_CODE_LENGTH];
        curve.GetMasterKeyFromSeed(seed, key, chainCode);
        return (key, chainCode);
    }

    /// <summary>
    /// Derives the master private key based on a seed and writes it to a provided buffer.
    /// Implements <see href="https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki#master-key-generation"/>.
    /// </summary>
    /// <param name="curve">Elliptic Curve to use</param>
    /// <param name="seed">Seed to base the derivation on</param>
    /// <param name="keyDestination">Span to write the master key to</param>
    /// <param name="chainCodeDestination">Span to write the chain code to</param>
    /// <returns>True if successful, false if not</returns>
    /// <exception cref="ArgumentNullException">The curve is null.</exception>
    public static bool TryGetMasterKeyFromSeed(ECCurve curve, ReadOnlySpan<byte> seed, Span<byte> keyDestination, Span<byte> chainCodeDestination)
    {
        ArgumentNullException.ThrowIfNull(curve, nameof(curve));
        if(!IsValidSeedLength(seed))
        {
            return false;
        }
        if(keyDestination.Length != curve.PrivateKeyLength
            || chainCodeDestination.Length != CHAIN_CODE_LENGTH
            || keyDestination.Overlaps(chainCodeDestination))
        {
            return false;
        }

        curve.GetMasterKeyFromSeed(seed, keyDestination, chainCodeDestination);
        return true;
    }

    /// <summary>
    /// Derives the master key using the given seed which is than used to derive a child key using the given path.
    /// Implements <see href="https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki#private-parent-key--private-child-key" />.
    /// </summary>
    /// <param name="curve">Elliptic Curve to use</param>
    /// <param name="seed">Seed to base the derivation on</param>
    /// <param name="path">BIP44 spec derivation path</param>
    /// <returns>Tuple of derived child key and the corresponding chain code</returns>
    /// <exception cref="ArgumentNullException">The curve is null.</exception>
    /// <exception cref="ArgumentException"><paramref name="seed"/> is not between <see cref="MIN_SEED_LENGTH"/> and <see cref="MAX_SEED_LENGTH"/> bytes long, or <paramref name="path"/> is not a valid derivation path.</exception>
    /// <exception cref="NotSupportedException">The curve does not support the path.</exception>
    public static (byte[] Key, byte[] ChainCode) DerivePath(ECCurve curve, ReadOnlySpan<byte> seed, ReadOnlySpan<char> path)
    {
        ArgumentNullException.ThrowIfNull(curve, nameof(curve));
        if(!IsValidSeedLength(seed))
        {
            throw new ArgumentException($"Invalid seed length, has to be between {MIN_SEED_LENGTH} and {MAX_SEED_LENGTH} bytes", nameof(seed));
        }

        byte[] keyBuffer = new byte[curve.PrivateKeyLength];
        byte[] chainCodeBuffer = new byte[CHAIN_CODE_LENGTH];

        int pathLength = BIP44.GetPathLength(path);
        var pathIndexes = pathLength > MAX_STACKALLOC_PATH_LENGTH
            ? new uint[pathLength]
            : stackalloc uint[pathLength];
        BIP44.Parse(path, pathIndexes, out _);

        curve.DerivePath(seed, keyBuffer, chainCodeBuffer, pathIndexes);
        return (keyBuffer, chainCodeBuffer);
    }

    /// <summary>
    /// Derives the master key using the given seed which is than used to derive a child key using the given path and writes it to a provided buffer.
    /// Implements <see href="https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki#private-parent-key--private-child-key" />.
    /// </summary>
    /// <param name="curve">Elliptic curve to use</param>
    /// <param name="seed">Seed to base the derivation on</param>
    /// <param name="keyDestination">Span to write the child key to</param>
    /// <param name="chainCodeDestination">Span to write the chain code to</param>
    /// <param name="path">BIP44 spec derivation path</param>
    /// <returns>True if successful, false if not</returns>
    /// <exception cref="ArgumentNullException">The curve is null.</exception>
    public static bool TryDerivePath(
        ECCurve curve,
        ReadOnlySpan<byte> seed,
        Span<byte> keyDestination,
        Span<byte> chainCodeDestination,
        ReadOnlySpan<char> path
    )
    {
        ArgumentNullException.ThrowIfNull(curve, nameof(curve));
        if(!IsValidSeedLength(seed))
        {
            return false;
        }
        if(keyDestination.Length != curve.PrivateKeyLength
            || chainCodeDestination.Length != CHAIN_CODE_LENGTH
            || keyDestination.Overlaps(chainCodeDestination))
        {
            return false;
        }

        int pathLength = BIP44.GetPathLength(path);
        var pathIndexes = pathLength > MAX_STACKALLOC_PATH_LENGTH
            ? new uint[pathLength]
            : stackalloc uint[pathLength];
        if(!BIP44.TryParse(path, pathIndexes, out _))
        {
            return false;
        }
        if(!curve.IsSupportedPath(pathIndexes))
        {
            return false;
        }

        curve.DerivePath(seed, keyDestination, chainCodeDestination, pathIndexes);
        return true;
    }

    /// <summary>
    /// Checks whether the given path is valid and can be derived on the given curve.
    /// </summary>
    /// <param name="curve">Elliptic curve to use</param>
    /// <param name="path">BIP44 spec derivation path</param>
    /// <returns>True if supported, false if not</returns>
    /// <exception cref="ArgumentNullException">The curve is null.</exception>
    public static bool IsSupportedPath(ECCurve curve, ReadOnlySpan<char> path)
    {
        ArgumentNullException.ThrowIfNull(curve, nameof(curve));

        int pathLength = BIP44.GetPathLength(path);
        var pathIndexes = pathLength > MAX_STACKALLOC_PATH_LENGTH
            ? new uint[pathLength]
            : stackalloc uint[pathLength];

        return BIP44.TryParse(path, pathIndexes, out _)
            && curve.IsSupportedPath(pathIndexes);
    }
}
