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
    /// <param name="key"></param>
    /// <returns></returns>
    public bool IsValidPrivateKey(ReadOnlySpan<byte> key)
    {
        var n = NBytes;
        return key.Length == n.Length
            && key.IndexOfAnyExcept((byte) 0) != -1
            && key.SequenceCompareTo(n) < 0;
    }

    /// <summary>
    /// Creates a compressed public key using the private key on this curve and writes it to a given destination buffer.
    /// </summary>
    /// <param name="privateKey"></param>
    /// <param name="destination"></param>
    public abstract void MakeCompressedPublicKey(ReadOnlySpan<byte> privateKey, Span<byte> destination);

    /// <summary>
    /// Creates an uncompressed public key using the private key on this curve and writes it to a given destination buffer.
    /// </summary>
    /// <param name="privateKey"></param>
    /// <param name="destination"></param>
    public abstract void MakeUncompressedPublicKey(ReadOnlySpan<byte> privateKey, Span<byte> destination);

    /// <summary>
    /// Signs a message hash using the given private key and writes the signature to the given destination.
    /// </summary>
    /// <param name="privateKey"></param>
    /// <param name="hash"><see cref="MessageHashLength"/> byte message hash.</param>
    /// <param name="destination"></param>
    public void Sign(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> hash, Span<byte> destination)
    {
        if(privateKey.Length != PrivateKeyLength)
        {
            throw new ArgumentException($"Invalid private key length, has to be {PrivateKeyLength} bytes", nameof(privateKey));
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
    /// <param name="destination"></param>
    public void SignRecoverable(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> hash, Span<byte> destination)
    {
        if(privateKey.Length != PrivateKeyLength)
        {
            throw new ArgumentException($"Invalid private key length, has to be {PrivateKeyLength} bytes", nameof(privateKey));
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

    ///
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

        try
        {
            if(index < Slip10.HARDENED_OFFSET)
            {
                MakeCompressedPublicKey(currentKey, dataBuffer[..^4]);
            }
            else
            {
                currentKey.CopyTo(dataBuffer[1..]);
            }

            BinaryPrimitives.WriteUInt32BigEndian(dataBuffer[^4..], index);

            var currentKeyNum = new BigInteger(currentKey, isUnsigned: true, isBigEndian: true);
            BigInteger newKeyNum = 0;

            var il = digest[..32];
            var newChainCode = digest[32..];

            while(true)
            {
                _ = HMACSHA512.HashData(currentChainCode, dataBuffer, digest);

                var ilNum = new BigInteger(il, isUnsigned: true, isBigEndian: true);

                // SLIP-10 / BIP32: the derived key is invalid if parse256(IL) >= n or ki == 0
                if(ilNum < N)
                {
                    newKeyNum = (ilNum + currentKeyNum) % N;

                    if(IsValidPrivateKey(newKeyNum))
                    {
                        break;
                    }
                }

                dataBuffer[0] = 1;
                newChainCode.CopyTo(dataBuffer[1..]);
            }

            int byteCount = newKeyNum.GetByteCount(isUnsigned: true);
            currentKey.Clear();
            _ = newKeyNum.TryWriteBytes(currentKey[^byteCount..], out _, isUnsigned: true, isBigEndian: true);
            newChainCode.CopyTo(currentChainCode);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dataBuffer);
            CryptographicOperations.ZeroMemory(digest);
        }
    }
}
