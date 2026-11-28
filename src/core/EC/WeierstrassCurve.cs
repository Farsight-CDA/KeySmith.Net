using Keysmith.Net.SLIP;
using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;

namespace Keysmith.Net.EC;

/// <summary>
/// Represents an elliptic curve.
/// </summary>
public abstract class WeierstrassCurve : ECCurve
{
    /// <summary>
    /// Gets the number of bytes that makes up an uncompressed public key on this curve.
    /// </summary>
    public abstract int UncompressedPublicKeyLength { get; }

    /// <summary>
    /// Gets the number of bytes that makes up a compressed public key on this curve.
    /// </summary>
    public abstract int CompressedPublicKeyLength { get; }

    /// <summary>
    /// Gets the number of bytes that makes up a non-recoverable signature on this curve.
    /// </summary>
    public abstract int NonRecoverableSignatureLength { get; }

    /// <summary>
    /// Gets the number of bytes that makes up a recoverable signature on this curve.
    /// </summary>
    public abstract int RecoverableSignatureLength { get; }

    /// <summary>
    /// Gets the number of bytes that makes up a message hash on this curve.
    /// </summary>
    public abstract int MessageHashLength { get; }

    /// <summary>
    /// The N parameter of the ECCurve.
    /// </summary>
    public abstract BigInteger N { get; }

    /// <summary>
    /// The big-endian encoded bytes of the N parameter of the ECCurve.
    /// </summary>
    public abstract ReadOnlySpan<byte> NBytes { get; }

    /// <inheritdoc/>
    public sealed override int PrivateKeyLength => NBytes.Length;

    /// <summary>
    /// Validates if the given key is valid for this ECCurve.
    /// </summary>
    /// <param name="key"></param>
    /// <returns></returns>
    public bool IsValidPrivateKey(BigInteger key)
        => key.Sign > 0 && key < N;

    /// <summary>
    /// Validates if the given key is valid for this ECCurve.
    /// </summary>
    /// <remarks>
    /// Runs in constant time with respect to the key value.
    /// </remarks>
    /// <param name="key"></param>
    /// <returns></returns>
    public bool IsValidPrivateKey(ReadOnlySpan<byte> key)
        => key.Length == PrivateKeyLength
        && ScalarArithmetic.IsInRange(key, NBytes);

    /// <summary>
    /// Creates a compressed public key using the private key on this curve and writes it to a given destination buffer.
    /// </summary>
    /// <param name="privateKey"></param>
    /// <param name="destination"><see cref="CompressedPublicKeyLength"/> byte destination.</param>
    /// <exception cref="ArgumentException"><paramref name="privateKey"/> is not a valid private key, or <paramref name="destination"/> has an invalid length.</exception>
    public void MakeCompressedPublicKey(ReadOnlySpan<byte> privateKey, Span<byte> destination)
    {
        if(!IsValidPrivateKey(privateKey))
        {
            throw new ArgumentException($"Invalid private key, has to be {PrivateKeyLength} bytes and in the range [1, n)", nameof(privateKey));
        }
        if(destination.Length != CompressedPublicKeyLength)
        {
            throw new ArgumentException($"Invalid destination length, has to be {CompressedPublicKeyLength} bytes", nameof(destination));
        }

        MakeCompressedPublicKeyInner(privateKey, destination);
    }

    /// <summary>
    /// Creates an uncompressed public key using the private key on this curve and writes it to a given destination buffer.
    /// </summary>
    /// <param name="privateKey"></param>
    /// <param name="destination"><see cref="UncompressedPublicKeyLength"/> byte destination.</param>
    /// <exception cref="ArgumentException"><paramref name="privateKey"/> is not a valid private key, or <paramref name="destination"/> has an invalid length.</exception>
    public void MakeUncompressedPublicKey(ReadOnlySpan<byte> privateKey, Span<byte> destination)
    {
        if(!IsValidPrivateKey(privateKey))
        {
            throw new ArgumentException($"Invalid private key, has to be {PrivateKeyLength} bytes and in the range [1, n)", nameof(privateKey));
        }
        if(destination.Length != UncompressedPublicKeyLength)
        {
            throw new ArgumentException($"Invalid destination length, has to be {UncompressedPublicKeyLength} bytes", nameof(destination));
        }

        MakeUncompressedPublicKeyInner(privateKey, destination);
    }

    /// <summary>
    /// Signs a message hash using the given private key and writes the signature to the given destination.
    /// </summary>
    /// <param name="privateKey"></param>
    /// <param name="hash"><see cref="MessageHashLength"/> byte message hash.</param>
    /// <param name="destination"><see cref="NonRecoverableSignatureLength"/> byte destination.</param>
    /// <exception cref="ArgumentException"><paramref name="privateKey"/> is not a valid private key, or a buffer has an invalid length.</exception>
    public void Sign(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> hash, Span<byte> destination)
    {
        if(!IsValidPrivateKey(privateKey))
        {
            throw new ArgumentException($"Invalid private key, has to be {PrivateKeyLength} bytes and in the range [1, n)", nameof(privateKey));
        }
        if(hash.Length != MessageHashLength)
        {
            throw new ArgumentException($"Invalid hash length, has to be {MessageHashLength} bytes", nameof(hash));
        }
        if(destination.Length != NonRecoverableSignatureLength)
        {
            throw new ArgumentException($"Invalid destination length, has to be {NonRecoverableSignatureLength} bytes", nameof(destination));
        }

        SignInner(privateKey, hash, destination, false);
    }

    /// <summary>
    /// Signs a message hash using the given private key and writes the recoverable signature to the given destination.
    /// </summary>
    /// <param name="privateKey"></param>
    /// <param name="hash"><see cref="MessageHashLength"/> byte message hash.</param>
    /// <param name="destination"><see cref="RecoverableSignatureLength"/> byte destination.</param>
    /// <exception cref="ArgumentException"><paramref name="privateKey"/> is not a valid private key, or a buffer has an invalid length.</exception>
    public void SignRecoverable(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> hash, Span<byte> destination)
    {
        if(!IsValidPrivateKey(privateKey))
        {
            throw new ArgumentException($"Invalid private key, has to be {PrivateKeyLength} bytes and in the range [1, n)", nameof(privateKey));
        }
        if(hash.Length != MessageHashLength)
        {
            throw new ArgumentException($"Invalid hash length, has to be {MessageHashLength} bytes", nameof(hash));
        }
        if(destination.Length != RecoverableSignatureLength)
        {
            throw new ArgumentException($"Invalid destination length, has to be {RecoverableSignatureLength} bytes", nameof(destination));
        }

        SignInner(privateKey, hash, destination, true);
    }

    /// <summary>
    /// Creates a compressed public key. Called with an already validated private key and a destination of <see cref="CompressedPublicKeyLength"/> bytes.
    /// </summary>
    /// <param name="privateKey"></param>
    /// <param name="destination"></param>
    protected abstract void MakeCompressedPublicKeyInner(ReadOnlySpan<byte> privateKey, Span<byte> destination);

    /// <summary>
    /// Creates an uncompressed public key. Called with an already validated private key and a destination of <see cref="UncompressedPublicKeyLength"/> bytes.
    /// </summary>
    /// <param name="privateKey"></param>
    /// <param name="destination"></param>
    protected abstract void MakeUncompressedPublicKeyInner(ReadOnlySpan<byte> privateKey, Span<byte> destination);

    /// <summary>
    /// Signs a message hash. Called with an already validated private key, a <see cref="MessageHashLength"/> byte hash
    /// and a destination of <see cref="RecoverableSignatureLength"/> or <see cref="NonRecoverableSignatureLength"/> bytes depending on <paramref name="recoverable"/>.
    /// </summary>
    /// <param name="privateKey"></param>
    /// <param name="hash"></param>
    /// <param name="destination"></param>
    /// <param name="recoverable"></param>
    protected abstract void SignInner(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> hash, Span<byte> destination, bool recoverable);

    internal override void GetMasterKeyFromSeed(ReadOnlySpan<byte> seed, Span<byte> keyDestination, Span<byte> chainCodeDestination)
    {
        Span<byte> buffer = stackalloc byte[64];

        try
        {
            _ = HMACSHA512.HashData(NameBytes, seed, buffer);

            var il = buffer[..32];
            var ir = buffer[32..];

            if(!IsValidPrivateKey(il))
            {
                GetMasterKeyFromSeed(buffer, il, ir);
            }

            il.CopyTo(keyDestination);
            ir.CopyTo(chainCodeDestination);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    internal override void GetChildKeyDerivation(Span<byte> currentKey, Span<byte> currentChainCode, uint index)
    {
        Span<byte> dataBuffer = stackalloc byte[37];
        Span<byte> digest = stackalloc byte[64];
        Span<byte> newKey = stackalloc byte[32];

        try
        {
            if(index < Slip10.HARDENED_OFFSET)
            {
                MakeCompressedPublicKeyInner(currentKey, dataBuffer[..^4]);
            }
            else
            {
                currentKey.CopyTo(dataBuffer[1..]);
            }

            BinaryPrimitives.WriteUInt32BigEndian(dataBuffer[^4..], index);

            var il = digest[..32];
            var newChainCode = digest[32..];

            while(true)
            {
                _ = HMACSHA512.HashData(currentChainCode, dataBuffer, digest);

                // SLIP-10 / BIP32: the derived key is invalid if parse256(IL) >= n or ki == 0
                // currentKey is always a valid private key here, as required by TryAddMod
                if(ScalarArithmetic.TryAddMod(currentKey, il, NBytes, newKey))
                {
                    break;
                }

                dataBuffer[0] = 1;
                newChainCode.CopyTo(dataBuffer[1..]);
            }

            newKey.CopyTo(currentKey);
            newChainCode.CopyTo(currentChainCode);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dataBuffer);
            CryptographicOperations.ZeroMemory(digest);
            CryptographicOperations.ZeroMemory(newKey);
        }
    }
}
