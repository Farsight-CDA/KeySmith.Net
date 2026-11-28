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

    ///
    protected BaseWeierstrassHdWallet(TCurve curve, ReadOnlySpan<byte> privateKey)
    {
        ArgumentNullException.ThrowIfNull(curve, nameof(curve));
        _curve = curve;

        _privateKey = privateKey.ToArray();

        _compressedPublicKey = new byte[_curve.CompressedPublicKeyLength];
        _uncompressedPublicKey = new byte[_curve.UncompressedPublicKeyLength];
        curve.MakeCompressedPublicKey(_privateKey, _compressedPublicKey);
        curve.MakeUncompressedPublicKey(_privateKey, _uncompressedPublicKey);
    }
    ///
    protected BaseWeierstrassHdWallet(TCurve curve, ReadOnlySpan<byte> seed, ReadOnlySpan<char> path)
    {
        ArgumentNullException.ThrowIfNull(curve, nameof(curve));
        _curve = curve;

        _privateKey = new byte[32];
        Span<byte> buffer = stackalloc byte[32];
        try
        {
            if(!Slip10.TryDerivePath(curve, seed, _privateKey, buffer, path))
            {
                throw new ArgumentException("Invalid path", nameof(path));
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }

        _compressedPublicKey = new byte[_curve.CompressedPublicKeyLength];
        _uncompressedPublicKey = new byte[_curve.UncompressedPublicKeyLength];
        curve.MakeCompressedPublicKey(_privateKey, _compressedPublicKey);
        curve.MakeUncompressedPublicKey(_privateKey, _uncompressedPublicKey);
    }
    ///
    protected BaseWeierstrassHdWallet(TCurve curve, ReadOnlySpan<byte> seed, params ReadOnlySpan<uint> path)
    {
        ArgumentNullException.ThrowIfNull(curve, nameof(curve));
        _curve = curve;

        _privateKey = new byte[32];
        Span<byte> buffer = stackalloc byte[32];
        try
        {
            if(!Slip10.TryDerivePath(curve, seed, _privateKey, buffer, path))
            {
                throw new ArgumentException("Invalid path", nameof(path));
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }

        _compressedPublicKey = new byte[_curve.CompressedPublicKeyLength];
        _uncompressedPublicKey = new byte[_curve.UncompressedPublicKeyLength];
        curve.MakeCompressedPublicKey(_privateKey, _compressedPublicKey);
        curve.MakeUncompressedPublicKey(_privateKey, _uncompressedPublicKey);
    }
    ///
    protected BaseWeierstrassHdWallet(TCurve curve, string mnemonic, string passphrase, ReadOnlySpan<char> path)
    {
        ArgumentNullException.ThrowIfNull(curve, nameof(curve));
        _curve = curve;

        Span<byte> seed = stackalloc byte[64];
        Span<byte> buffer = stackalloc byte[32];
        try
        {
            if(!BIP39.TryMnemonicToSeed(seed, mnemonic, passphrase))
            {
                throw new ArgumentException("Invalid mnemonics", nameof(mnemonic));
            }

            _privateKey = new byte[32];
            if(!Slip10.TryDerivePath(curve, seed, _privateKey, buffer, path))
            {
                throw new ArgumentException("Invalid path", nameof(path));
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
            CryptographicOperations.ZeroMemory(buffer);
        }

        _compressedPublicKey = new byte[_curve.CompressedPublicKeyLength];
        _uncompressedPublicKey = new byte[_curve.UncompressedPublicKeyLength];
        curve.MakeCompressedPublicKey(_privateKey, _compressedPublicKey);
        curve.MakeUncompressedPublicKey(_privateKey, _uncompressedPublicKey);
    }
    ///
    protected BaseWeierstrassHdWallet(TCurve curve, string mnemonic, string passphrase, params ReadOnlySpan<uint> path)
    {
        ArgumentNullException.ThrowIfNull(curve, nameof(curve));
        _curve = curve;

        Span<byte> seed = stackalloc byte[64];
        Span<byte> buffer = stackalloc byte[32];
        try
        {
            if(!BIP39.TryMnemonicToSeed(seed, mnemonic, passphrase))
            {
                throw new ArgumentException("Invalid mnemonics", nameof(mnemonic));
            }

            _privateKey = new byte[32];
            if(!Slip10.TryDerivePath(curve, seed, _privateKey, buffer, path))
            {
                throw new ArgumentException("Invalid path", nameof(path));
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
            CryptographicOperations.ZeroMemory(buffer);
        }

        _compressedPublicKey = new byte[_curve.CompressedPublicKeyLength];
        _uncompressedPublicKey = new byte[_curve.UncompressedPublicKeyLength];
        curve.MakeCompressedPublicKey(_privateKey, _compressedPublicKey);
        curve.MakeUncompressedPublicKey(_privateKey, _uncompressedPublicKey);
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
