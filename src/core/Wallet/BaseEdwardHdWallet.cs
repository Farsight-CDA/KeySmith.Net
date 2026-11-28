using Keysmith.Net.BIP;
using Keysmith.Net.EC;
using Keysmith.Net.SLIP;
using System.Security.Cryptography;

namespace Keysmith.Net.Wallet;

/// <summary>
/// Base class containing blockchain agnostic standards to be inherited by chain specific wallets.
/// Dispose the wallet to zero the private key once it is no longer needed.
/// </summary>
public abstract class BaseEdwardHdWallet<TCurve> : IDisposable
    where TCurve : EdwardCurve
{
    /// <summary>
    /// The underlying elliptic curve of the wallet.
    /// </summary>
    protected readonly TCurve _curve;
    /// <summary>
    /// Private key of the wallet.
    /// </summary>
    protected readonly byte[] _privateKey;
    /// <summary>
    /// Public key of the wallet.
    /// </summary>
    protected readonly byte[] _publicKey;
    private bool _disposed;

    /// <summary>
    /// Creates a wallet from a raw private key. The key is used as is, without any derivation.
    /// To derive the master key from a seed, use a seed constructor with the path <c>"m"</c>.
    /// </summary>
    /// <param name="curve">Elliptic curve to use</param>
    /// <param name="privateKey">Raw private key, not a seed</param>
    /// <exception cref="ArgumentNullException"><paramref name="curve"/> is null.</exception>
    /// <exception cref="ArgumentException"><paramref name="privateKey"/> is not <see cref="Keysmith.Net.EC.ECCurve.PrivateKeyLength"/> bytes long.</exception>
    protected BaseEdwardHdWallet(TCurve curve, ReadOnlySpan<byte> privateKey)
    {
        ArgumentNullException.ThrowIfNull(curve, nameof(curve));
        if(privateKey.Length != curve.PrivateKeyLength)
        {
            throw new ArgumentException($"Invalid private key length, has to be {curve.PrivateKeyLength} bytes", nameof(privateKey));
        }
        _curve = curve;

        _privateKey = GC.AllocateArray<byte>(privateKey.Length, pinned: true);
        privateKey.CopyTo(_privateKey);

        try
        {
            _publicKey = new byte[_curve.PublicKeyLength];
            curve.MakePublicKey(_privateKey, _publicKey);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(_privateKey);
            throw;
        }
    }
    ///
    protected BaseEdwardHdWallet(TCurve curve, ReadOnlySpan<byte> seed, ReadOnlySpan<char> path)
    {
        ArgumentNullException.ThrowIfNull(curve, nameof(curve));
        if(!Slip10.IsValidSeedLength(seed))
        {
            throw new ArgumentException($"Invalid seed length, has to be between {Slip10.MIN_SEED_LENGTH} and {Slip10.MAX_SEED_LENGTH} bytes", nameof(seed));
        }
        _curve = curve;

        Span<byte> buffer = stackalloc byte[32];
        _privateKey = GC.AllocateArray<byte>(32, pinned: true);
        try
        {
            if(!Slip10.TryDerivePath(curve, seed, _privateKey, buffer, path))
            {
                throw new ArgumentException("Invalid path", nameof(path));
            }

            _publicKey = new byte[_curve.PublicKeyLength];
            curve.MakePublicKey(_privateKey, _publicKey);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(_privateKey);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }
    ///
    protected BaseEdwardHdWallet(TCurve curve, string mnemonic, string passphrase, ReadOnlySpan<char> path)
    {
        ArgumentNullException.ThrowIfNull(curve, nameof(curve));
        ArgumentNullException.ThrowIfNull(mnemonic);
        ArgumentNullException.ThrowIfNull(passphrase);
        _curve = curve;

        Span<byte> seed = stackalloc byte[64];
        Span<byte> buffer = stackalloc byte[32];
        _privateKey = GC.AllocateArray<byte>(32, pinned: true);
        try
        {
            if(!BIP39.TryMnemonicToSeed(seed, mnemonic, passphrase))
            {
                throw new ArgumentException("Invalid mnemonics", nameof(mnemonic));
            }

            if(!Slip10.TryDerivePath(curve, seed, _privateKey, buffer, path))
            {
                throw new ArgumentException("Invalid path", nameof(path));
            }

            _publicKey = new byte[_curve.PublicKeyLength];
            curve.MakePublicKey(_privateKey, _publicKey);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(_privateKey);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
            CryptographicOperations.ZeroMemory(buffer);
        }
    }
    /// <summary>
    /// Signs the given message and returns the signature as an array.
    /// </summary>
    /// <param name="data"></param>
    /// <returns></returns>
    public byte[] Sign(ReadOnlySpan<byte> data)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        byte[] signature = new byte[_curve.SignatureLength];
        _curve.Sign(_privateKey, data, signature);
        return signature;
    }

    /// <summary>
    /// Signs the given message and writes it to a given destination span.
    /// </summary>
    /// <param name="data"></param>
    /// <param name="destination"></param>
    /// <returns></returns>
    public bool TrySign(ReadOnlySpan<byte> data, Span<byte> destination)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        if(destination.Length != _curve.SignatureLength)
        {
            return false;
        }

        _curve.Sign(_privateKey, data, destination);
        return true;
    }

    /// <summary>
    /// Zeroes the private key. The wallet cannot sign afterwards.
    /// </summary>
    public void Dispose()
    {
        Dispose(true);
        GC.SuppressFinalize(this);
    }

    /// <summary>
    /// Zeroes the private key. Derived wallets holding additional secrets should override this and call the base implementation.
    /// </summary>
    /// <param name="disposing"></param>
    protected virtual void Dispose(bool disposing)
    {
        if(_disposed)
        {
            return;
        }

        CryptographicOperations.ZeroMemory(_privateKey);
        _disposed = true;
    }
}
