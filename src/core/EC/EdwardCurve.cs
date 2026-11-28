using Keysmith.Net.SLIP;
using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Keysmith.Net.EC;

/// <summary>
/// Represents an edwards curve.
/// </summary>
public abstract class EdwardCurve : ECCurve
{
    /// <summary>
    /// Gets the number of bytes that makes up a public key on this curve.
    /// </summary>
    public abstract int PublicKeyLength { get; }

    /// <summary>
    /// Gets the number of bytes that makes up a signature on this curve.
    /// </summary>
    public abstract int SignatureLength { get; }

    /// <summary>
    /// Creates a public key using the private key on this curve and writes it to a given destination buffer.
    /// </summary>
    /// <param name="privateKey"><see cref="ECCurve.PrivateKeyLength"/> byte private key.</param>
    /// <param name="destination"><see cref="PublicKeyLength"/> byte destination.</param>
    /// <exception cref="ArgumentException"><paramref name="privateKey"/> or <paramref name="destination"/> has an invalid length.</exception>
    public void MakePublicKey(ReadOnlySpan<byte> privateKey, Span<byte> destination)
    {
        if(privateKey.Length != PrivateKeyLength)
        {
            throw new ArgumentException($"Invalid private key length, has to be {PrivateKeyLength} bytes", nameof(privateKey));
        }
        if(destination.Length != PublicKeyLength)
        {
            throw new ArgumentException($"Invalid destination length, has to be {PublicKeyLength} bytes", nameof(destination));
        }

        MakePublicKeyInner(privateKey, destination);
    }

    /// <summary>
    /// Signs data using the given private key and writes it to the given destination.
    /// </summary>
    /// <param name="privateKey"><see cref="ECCurve.PrivateKeyLength"/> byte private key.</param>
    /// <param name="data"></param>
    /// <param name="destination"><see cref="SignatureLength"/> byte destination.</param>
    /// <exception cref="ArgumentException"><paramref name="privateKey"/> or <paramref name="destination"/> has an invalid length.</exception>
    public void Sign(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> data, Span<byte> destination)
    {
        if(privateKey.Length != PrivateKeyLength)
        {
            throw new ArgumentException($"Invalid private key length, has to be {PrivateKeyLength} bytes", nameof(privateKey));
        }
        if(destination.Length != SignatureLength)
        {
            throw new ArgumentException($"Invalid destination length, has to be {SignatureLength} bytes", nameof(destination));
        }

        SignInner(privateKey, data, destination);
    }

    /// <summary>
    /// Creates a public key. Called with a private key of <see cref="ECCurve.PrivateKeyLength"/> bytes and a destination of <see cref="PublicKeyLength"/> bytes.
    /// </summary>
    /// <param name="privateKey"></param>
    /// <param name="destination"></param>
    protected abstract void MakePublicKeyInner(ReadOnlySpan<byte> privateKey, Span<byte> destination);

    /// <summary>
    /// Signs data. Called with a private key of <see cref="ECCurve.PrivateKeyLength"/> bytes and a destination of <see cref="SignatureLength"/> bytes.
    /// </summary>
    /// <param name="privateKey"></param>
    /// <param name="data"></param>
    /// <param name="destination"></param>
    protected abstract void SignInner(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> data, Span<byte> destination);

    internal override void GetMasterKeyFromSeed(ReadOnlySpan<byte> seed, Span<byte> keyDestination, Span<byte> chainCodeDestination)
    {
        Span<byte> buffer = stackalloc byte[64];

        try
        {
            _ = HMACSHA512.HashData(NameBytes, seed, buffer);

            var il = buffer[..32];
            var ir = buffer[32..];

            il.CopyTo(keyDestination);
            ir.CopyTo(chainCodeDestination);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    internal override bool IsSupportedPath(ReadOnlySpan<uint> path)
    {
        foreach(uint index in path)
        {
            if(index < Slip10.HARDENED_OFFSET)
            {
                return false;
            }
        }

        return true;
    }

    internal override void GetChildKeyDerivation(Span<byte> currentKey, Span<byte> currentChainCode, uint index)
    {
        if(index < Slip10.HARDENED_OFFSET)
        {
            throw new NotSupportedException("Edwards curves do not support derivation paths with un-hardened elements");
        }

        Span<byte> dataBuffer = stackalloc byte[37];
        Span<byte> digest = stackalloc byte[64];

        try
        {
            currentKey.CopyTo(dataBuffer[1..]);
            BinaryPrimitives.WriteUInt32BigEndian(dataBuffer[^4..], index);

            _ = HMACSHA512.HashData(currentChainCode, dataBuffer, digest);

            digest[..32].CopyTo(currentKey);
            digest[32..].CopyTo(currentChainCode);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dataBuffer);
            CryptographicOperations.ZeroMemory(digest);
        }
    }
}
