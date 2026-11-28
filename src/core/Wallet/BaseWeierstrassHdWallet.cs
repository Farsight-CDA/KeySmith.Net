using Keysmith.Net.BIP;
using Keysmith.Net.EC;
using Keysmith.Net.SLIP;
using System.Security.Cryptography;

namespace Keysmith.Net.Wallet;

/// <summary>
/// Base class containing blockchain agnostic standards to be inherited by chain specific wallets.
/// Dispose the wallet to zero the private key once it is no longer needed.
/// </summary>
public abstract class BaseWeierstrassHdWallet<TCurve> : IDisposable
    where TCurve : WeierstrassCurve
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
    /// Compressed public key of the wallet.
    /// </summary>
    protected readonly byte[] _compressedPublicKey;
    /// <summary>
    /// Uncompressed public key of the wallet.
    /// </summary>
    protected readonly byte[] _uncompressedPublicKey;

    private bool _disposed;

    /// <summary>
    /// Creates a wallet from a raw private key. The key is used as is, without any derivation.
    /// To derive the master key from a seed, use a seed constructor with the path <c>"m"</c>.
    /// </summary>
    /// <param name="curve">Elliptic curve to use</param>
    /// <param name="privateKey">Raw private key, not a seed</param>
    /// <exception cref="ArgumentNullException"><paramref name="curve"/> is null.</exception>
    /// <exception cref="ArgumentException"><paramref name="privateKey"/> is not a valid private key on <paramref name="curve"/>.</exception>
    protected BaseWeierstrassHdWallet(TCurve curve, ReadOnlySpan<byte> privateKey)
    {
        ArgumentNullException.ThrowIfNull(curve, nameof(curve));
        if(!curve.IsValidPrivateKey(privateKey))
        {
            throw new ArgumentException($"Invalid private key, has to be {curve.PrivateKeyLength} bytes and in the range [1, n)", nameof(privateKey));
        }
        _curve = curve;

        _privateKey = GC.AllocateArray<byte>(privateKey.Length, pinned: true);
        privateKey.CopyTo(_privateKey);

        try
        {
            _compressedPublicKey = new byte[_curve.CompressedPublicKeyLength];
            _uncompressedPublicKey = new byte[_curve.UncompressedPublicKeyLength];
            curve.MakeCompressedPublicKey(_privateKey, _compressedPublicKey);
            curve.MakeUncompressedPublicKey(_privateKey, _uncompressedPublicKey);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(_privateKey);
            throw;
        }
    }
    ///
    protected BaseWeierstrassHdWallet(TCurve curve, ReadOnlySpan<byte> seed, ReadOnlySpan<char> path)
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

            _compressedPublicKey = new byte[_curve.CompressedPublicKeyLength];
            _uncompressedPublicKey = new byte[_curve.UncompressedPublicKeyLength];
            curve.MakeCompressedPublicKey(_privateKey, _compressedPublicKey);
            curve.MakeUncompressedPublicKey(_privateKey, _uncompressedPublicKey);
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
    protected BaseWeierstrassHdWallet(TCurve curve, string mnemonic, string passphrase, ReadOnlySpan<char> path)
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

            _compressedPublicKey = new byte[_curve.CompressedPublicKeyLength];
            _uncompressedPublicKey = new byte[_curve.UncompressedPublicKeyLength];
            curve.MakeCompressedPublicKey(_privateKey, _compressedPublicKey);
            curve.MakeUncompressedPublicKey(_privateKey, _uncompressedPublicKey);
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
    /// Signs the given message hash and returns the signature as an array.
    /// </summary>
    /// <param name="hash"><see cref="WeierstrassCurve.MessageHashLength"/> byte message hash.</param>
    /// <returns></returns>
    public byte[] Sign(ReadOnlySpan<byte> hash)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        byte[] signature = new byte[_curve.NonRecoverableSignatureLength];
        _curve.Sign(_privateKey, hash, signature);
        return signature;
    }

    /// <summary>
    /// Signs the given message hash and returns the recoverable signature as an array.
    /// </summary>
    /// <param name="hash"><see cref="WeierstrassCurve.MessageHashLength"/> byte message hash.</param>
    /// <returns></returns>
    public byte[] SignRecoverable(ReadOnlySpan<byte> hash)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        byte[] signature = new byte[_curve.RecoverableSignatureLength];
        _curve.SignRecoverable(_privateKey, hash, signature);
        return signature;
    }

    /// <summary>
    /// Signs the given message hash and writes the signature to a given destination span.
    /// </summary>
    /// <param name="hash"><see cref="WeierstrassCurve.MessageHashLength"/> byte message hash.</param>
    /// <param name="destination"></param>
    /// <returns><see langword="false"/> if the destination has an invalid length.</returns>
    public bool TrySign(ReadOnlySpan<byte> hash, Span<byte> destination)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        if(destination.Length != _curve.NonRecoverableSignatureLength)
        {
            return false;
        }

        _curve.Sign(_privateKey, hash, destination);
        return true;
    }

    /// <summary>
    /// Signs the given message hash and writes the recoverable signature to a given destination span.
    /// </summary>
    /// <param name="hash"><see cref="WeierstrassCurve.MessageHashLength"/> byte message hash.</param>
    /// <param name="destination"></param>
    /// <returns><see langword="false"/> if the destination has an invalid length.</returns>
    public bool TrySignRecoverable(ReadOnlySpan<byte> hash, Span<byte> destination)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        if(destination.Length != _curve.RecoverableSignatureLength)
        {
            return false;
        }

        _curve.SignRecoverable(_privateKey, hash, destination);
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
