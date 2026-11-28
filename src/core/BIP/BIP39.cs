using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text;

namespace Keysmith.Net.BIP;

/// <summary>
/// Implementation of BIP39 following this spec
/// <see href="https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki"/>
/// </summary>
public static class BIP39
{
    /// <summary>
    /// Whether <see cref="String.Normalize(NormalizationForm)"/> actually performs NFKD normalization.
    /// It silently returns its input unchanged when globalization invariant mode is enabled.
    /// </summary>
    private static readonly bool _isNormalizationSupported = "ﬁ".Normalize(NormalizationForm.FormKD) == "fi";

    /// <summary>
    /// Converts english mnemonic words into a seed.
    /// </summary>
    /// <remarks>
    /// Inputs containing non-ASCII characters require Unicode NFKD normalization,
    /// which is unavailable when globalization invariant mode is enabled.
    /// </remarks>
    /// <param name="mnemonic">mnemonic words</param>
    /// <param name="passphrase">optional passphrase</param>
    /// <returns>The 64-byte seed.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="mnemonic"/> or <paramref name="passphrase"/> is null.</exception>
    /// <exception cref="ArgumentException"><paramref name="mnemonic"/> is empty, or either input contains invalid Unicode text.</exception>
    /// <exception cref="PlatformNotSupportedException">Either input contains non-ASCII characters and Unicode normalization is unavailable because globalization invariant mode is enabled.</exception>
    public static byte[] MnemonicToSeed(string mnemonic, string passphrase = "")
    {
        ArgumentException.ThrowIfNullOrEmpty(mnemonic);
        ArgumentNullException.ThrowIfNull(passphrase);

        string normalizedMnemonic = NormalizeOrThrow(mnemonic);
        string normalizedPassphrase = NormalizeOrThrow(passphrase);

        byte[] buffer = new byte[64];
        DeriveSeed(buffer, normalizedMnemonic, normalizedPassphrase);
        return buffer;
    }

    /// <summary>
    /// Converts english mnemonic words into a seed and writes it to a given buffer.
    /// </summary>
    /// <remarks>
    /// Inputs containing non-ASCII characters require Unicode NFKD normalization,
    /// which is unavailable when globalization invariant mode is enabled.
    /// </remarks>
    /// <param name="destination">Span to write the seed to</param>
    /// <param name="mnemonic">Mnemonic words</param>
    /// <param name="passphrase">Optional passphrase</param>
    /// <returns>
    /// <see langword="true"/> if the seed was written; otherwise, <see langword="false"/>.
    /// Also returns <see langword="false"/> if either input contains invalid Unicode text.
    /// </returns>
    /// <exception cref="PlatformNotSupportedException">Either input contains non-ASCII characters and Unicode normalization is unavailable because globalization invariant mode is enabled.</exception>
    public static bool TryMnemonicToSeed(Span<byte> destination, string mnemonic, string passphrase = "")
    {
        if(destination.Length != 64 || String.IsNullOrEmpty(mnemonic) || passphrase is null)
        {
            return false;
        }

        if(!TryNormalize(mnemonic, out string? normalizedMnemonic) || !TryNormalize(passphrase, out string? normalizedPassphrase))
        {
            return false;
        }

        DeriveSeed(destination, normalizedMnemonic, normalizedPassphrase);
        return true;
    }

    private static string NormalizeOrThrow(string value)
    {
        if(Ascii.IsValid(value))
        {
            return value;
        }
        //
        return _isNormalizationSupported
            ? value.Normalize(NormalizationForm.FormKD)
            : throw new PlatformNotSupportedException(
                "BIP39 inputs containing non-ASCII characters require Unicode NFKD normalization, which is unavailable when globalization invariant mode is enabled."
            );
    }

    private static bool TryNormalize(string value, [NotNullWhen(true)] out string? normalized)
    {
        if(Ascii.IsValid(value))
        {
            normalized = value;
            return true;
        }

        if(!_isNormalizationSupported)
        {
            throw new PlatformNotSupportedException(
                "BIP39 inputs containing non-ASCII characters require Unicode NFKD normalization, which is unavailable when globalization invariant mode is enabled."
            );
        }

        try
        {
            normalized = value.Normalize(NormalizationForm.FormKD);
            return true;
        }
        catch(ArgumentException)
        {
            normalized = null;
            return false;
        }
    }

    private static void DeriveSeed(Span<byte> destination, string normalizedMnemonic, string normalizedPassphrase)
    {
        string normalizedSaltedPassword = $"mnemonic{normalizedPassphrase}";

        int passwordSize = Encoding.UTF8.GetByteCount(normalizedMnemonic);
        int saltBufferSize = Encoding.UTF8.GetByteCount(normalizedSaltedPassword);

        byte[]? rentedPasswordBuffer = null;
        byte[]? rentedSaltBuffer = null;

        var passwordBuffer = passwordSize > 1024
            ? (rentedPasswordBuffer = ArrayPool<byte>.Shared.Rent(passwordSize)).AsSpan(0, passwordSize)
            : stackalloc byte[passwordSize];
        var saltBuffer = saltBufferSize > 1024
            ? (rentedSaltBuffer = ArrayPool<byte>.Shared.Rent(saltBufferSize)).AsSpan(0, saltBufferSize)
            : stackalloc byte[saltBufferSize];

        try
        {
            _ = Encoding.UTF8.GetBytes(normalizedMnemonic, passwordBuffer);
            _ = Encoding.UTF8.GetBytes(normalizedSaltedPassword, saltBuffer);

            Rfc2898DeriveBytes.Pbkdf2(passwordBuffer, saltBuffer, destination, 2048, HashAlgorithmName.SHA512);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBuffer);
            CryptographicOperations.ZeroMemory(saltBuffer);

            if(rentedPasswordBuffer is not null)
            {
                ArrayPool<byte>.Shared.Return(rentedPasswordBuffer, clearArray: true);
            }
            if(rentedSaltBuffer is not null)
            {
                ArrayPool<byte>.Shared.Return(rentedSaltBuffer, clearArray: true);
            }
        }
    }
}
