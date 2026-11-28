using System.Buffers;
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
    /// Converts english mnemonic words into a seed.
    /// </summary>
    /// <param name="mnemonic">mnemonic words</param>
    /// <param name="passphrase">optional passphrase</param>
    /// <returns>The 64-byte seed.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="mnemonic"/> or <paramref name="passphrase"/> is null.</exception>
    /// <exception cref="ArgumentException"><paramref name="mnemonic"/> is empty, or either input contains invalid Unicode text.</exception>
    public static byte[] MnemonicToSeed(string mnemonic, string passphrase = "")
    {
        ArgumentException.ThrowIfNullOrEmpty(mnemonic);
        ArgumentNullException.ThrowIfNull(passphrase);

        byte[] buffer = new byte[64];
        DeriveSeed(buffer, mnemonic.Normalize(NormalizationForm.FormKD), passphrase.Normalize(NormalizationForm.FormKD));
        return buffer;
    }

    /// <summary>
    /// Converts english mnemonic words into a seed and writes it to a given buffer.
    /// </summary>
    /// <param name="destination">Span to write the seed to</param>
    /// <param name="mnemonic">Mnemonic words</param>
    /// <param name="passphrase">Optional passphrase</param>
    /// <returns><see langword="true"/> if the seed was written; otherwise, <see langword="false"/>.</returns>
    public static bool TryMnemonicToSeed(Span<byte> destination, string mnemonic, string passphrase = "")
    {
        if(destination.Length != 64 || String.IsNullOrEmpty(mnemonic) || passphrase is null)
        {
            return false;
        }

        string normalizedMnemonic;
        string normalizedPassphrase;
        try
        {
            normalizedMnemonic = mnemonic.Normalize(NormalizationForm.FormKD);
            normalizedPassphrase = passphrase.Normalize(NormalizationForm.FormKD);
        }
        catch(ArgumentException)
        {
            return false;
        }

        DeriveSeed(destination, normalizedMnemonic, normalizedPassphrase);
        return true;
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
