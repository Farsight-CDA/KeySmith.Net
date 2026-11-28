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
    /// To derive the master key from a seed, use a seed constructor with the path <c>"m"</c> or an empty raw path.
    /// </summary>
    /// <param name="curve">Elliptic curve to use</param>
    /// <param name="privateKey">Raw private key, not a seed</param>
    protected BaseEdwardHdWallet(TCurve curve, ReadOnlySpan<byte> privateKey)
    {
        ArgumentNullException.ThrowIfNull(curve, nameof(curve));
        _curve = curve;

        _privateKey = privateKey.ToArray();
        _publicKey = new byte[_curve.PublicKeyLength];
        curve.MakePublicKey(_privateKey, _publicKey);
    }
    ///
    protected BaseEdwardHdWallet(TCurve curve, ReadOnlySpan<byte> seed, ReadOnlySpan<char> path)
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

        _publicKey = new byte[_curve.PublicKeyLength];
        curve.MakePublicKey(_privateKey, _publicKey);
    }
    /// <summary>
    /// Creates a wallet by deriving the given raw path from a seed.
    /// The path is intentionally not <see langword="params"/>: omitting it would silently bind to the private key constructor.
    /// </summary>
    /// <param name="curve">Elliptic curve to use</param>
    /// <param name="seed">Seed to base the derivation on</param>
    /// <param name="path">Raw path to use. An empty path selects the master key.</param>
    protected BaseEdwardHdWallet(TCurve curve, ReadOnlySpan<byte> seed, ReadOnlySpan<uint> path)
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

        _publicKey = new byte[_curve.PublicKeyLength];
        curve.MakePublicKey(_privateKey, _publicKey);
    }
    ///
    protected BaseEdwardHdWallet(TCurve curve, string mnemonic, string passphrase, ReadOnlySpan<char> path)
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

        _publicKey = new byte[_curve.PublicKeyLength];
        curve.MakePublicKey(_privateKey, _publicKey);
    }
    ///
    protected BaseEdwardHdWallet(TCurve curve, string mnemonic, string passphrase, params ReadOnlySpan<uint> path)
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

        _publicKey = new byte[_curve.PublicKeyLength];
        curve.MakePublicKey(_privateKey, _publicKey);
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
