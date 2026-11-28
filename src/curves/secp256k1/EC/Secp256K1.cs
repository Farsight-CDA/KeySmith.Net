using System.Numerics;
using Secp256k1Native = Secp256k1Net.Secp256k1;

namespace Keysmith.Net.EC;

/// <summary>
/// <see href="https://neuromancer.sk/std/secg/secp256k1" />
/// </summary>
/// <remarks>
/// All inputs and outputs use the standard SEC1 / compact encodings:
/// <list type="bullet">
/// <item>Compressed public keys are 33 bytes: <c>0x02|0x03 ‖ X</c>.</item>
/// <item>Uncompressed public keys are 65 bytes: <c>0x04 ‖ X ‖ Y</c>.</item>
/// <item>Non-recoverable signatures are 64 bytes: <c>r ‖ s</c>, big-endian, low-S.</item>
/// <item>Recoverable signatures are 65 bytes: <c>r ‖ s ‖ v</c>, big-endian, low-S, with <c>v</c> being the recovery id (0 or 1).</item>
/// </list>
/// </remarks>
public sealed class Secp256k1 : WeierstrassCurve
{
    /// <summary>
    /// Singleton instance of the Secp256k1 elliptic curve.
    /// </summary>
    public static readonly Secp256k1 Instance = new Secp256k1();
    private static readonly Secp256k1Native _secp256k1 = new Secp256k1Native();

    private static readonly byte[] _nBytes = Convert.FromHexString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141");
    private static readonly BigInteger _n = new BigInteger(_nBytes, true, true);

    /// <inheritdoc/>
    public override int UncompressedPublicKeyLength => Secp256k1Native.SERIALIZED_UNCOMPRESSED_PUBKEY_LENGTH;
    /// <inheritdoc/>
    public override int CompressedPublicKeyLength => Secp256k1Native.SERIALIZED_COMPRESSED_PUBKEY_LENGTH;
    /// <inheritdoc/>
    public override int NonRecoverableSignatureLength => Secp256k1Native.SERIALIZED_SIGNATURE_SIZE;
    /// <inheritdoc/>
    public override int RecoverableSignatureLength => Secp256k1Native.SERIALIZED_SIGNATURE_SIZE + 1;
    /// <inheritdoc/>
    public override int MessageHashLength => Secp256k1Native.HASH_LENGTH;

    /// <inheritdoc/>
    public override BigInteger N => _n;
    /// <inheritdoc/>
    public override ReadOnlySpan<byte> NBytes => _nBytes;
    /// <inheritdoc/>
    protected override ReadOnlySpan<byte> NameBytes => "Bitcoin seed"u8;

    private Secp256k1() { }

    /// <inheritdoc/>
    public override void MakeCompressedPublicKey(ReadOnlySpan<byte> privateKey, Span<byte> destination)
    {
        if(privateKey.Length != PrivateKeyLength)
        {
            throw new ArgumentException($"Invalid private key length, has to be {PrivateKeyLength} bytes", nameof(privateKey));
        }
        if(destination.Length != CompressedPublicKeyLength)
        {
            throw new ArgumentException($"Invalid destination length, has to be {CompressedPublicKeyLength} bytes", nameof(destination));
        }

        MakeSerializedPublicKey(privateKey, destination, Secp256k1Net.Secp256k1EcFlags.Compressed);
    }

    /// <inheritdoc/>
    public override void MakeUncompressedPublicKey(ReadOnlySpan<byte> privateKey, Span<byte> destination)
    {
        if(privateKey.Length != PrivateKeyLength)
        {
            throw new ArgumentException($"Invalid private key length, has to be {PrivateKeyLength} bytes", nameof(privateKey));
        }
        if(destination.Length != UncompressedPublicKeyLength)
        {
            throw new ArgumentException($"Invalid destination length, has to be {UncompressedPublicKeyLength} bytes", nameof(destination));
        }

        MakeSerializedPublicKey(privateKey, destination, Secp256k1Net.Secp256k1EcFlags.Uncompressed);
    }

    private static void MakeSerializedPublicKey(ReadOnlySpan<byte> privateKey, Span<byte> destination, Secp256k1Net.Secp256k1EcFlags flags)
    {
        Span<byte> publicKey = stackalloc byte[Secp256k1Native.UNSERIALIZED_PUBKEY_LENGTH];

        if(!_secp256k1.EcPubkeyCreate(publicKey, privateKey))
        {
            throw new InvalidOperationException("Creating secp256k1 public key failed");
        }

        nuint outputLength = (nuint) destination.Length;
        if(!_secp256k1.EcPubkeySerialize(destination, ref outputLength, publicKey, flags) || outputLength != (nuint) destination.Length)
        {
            throw new InvalidOperationException("Serializing secp256k1 public key failed");
        }
    }

    /// <inheritdoc/>
    protected override void SignInner(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> hash, Span<byte> destination, bool recoverable)
    {
        if(recoverable)
        {
            if(destination.Length != RecoverableSignatureLength)
            {
                throw new ArgumentException($"Invalid destination length, has to be {RecoverableSignatureLength} bytes", nameof(destination));
            }

            // UNSERIALIZED_SIGNATURE_SIZE (65) is the size of the internal recoverable signature struct
            Span<byte> signature = stackalloc byte[Secp256k1Native.UNSERIALIZED_SIGNATURE_SIZE];

            if(!_secp256k1.EcdsaSignRecoverable(signature, hash, privateKey))
            {
                throw new NotSupportedException("Signing with secp256k1 failed");
            }
            if(!_secp256k1.EcdsaRecoverableSignatureSerializeCompact(destination[..^1], out int recoveryId, signature))
            {
                throw new NotSupportedException("Serializing recoverable signature failed");
            }

            destination[^1] = (byte) recoveryId;
        }
        else
        {
            if(destination.Length != NonRecoverableSignatureLength)
            {
                throw new ArgumentException($"Invalid destination length, has to be {NonRecoverableSignatureLength} bytes", nameof(destination));
            }

            // UNSERIALIZED_SIGNATURE_LENGTH (64) is the size of the internal non-recoverable signature struct
            Span<byte> signature = stackalloc byte[Secp256k1Native.UNSERIALIZED_SIGNATURE_LENGTH];

            if(!_secp256k1.EcdsaSign(signature, hash, privateKey))
            {
                throw new NotSupportedException("Signing with secp256k1 failed");
            }
            if(!_secp256k1.EcdsaSignatureSerializeCompact(destination, signature))
            {
                throw new NotSupportedException("Serializing signature failed");
            }
        }
    }

    /// <summary>
    /// Verifies a 64 byte compact <c>r ‖ s</c> signature over a 32 byte message hash.
    /// Accepts both compressed (33 bytes) and uncompressed (65 bytes) public keys.
    /// Signatures with a high S value are rejected, as produced signatures are always normalized to low S.
    /// </summary>
    /// <param name="publicKey"></param>
    /// <param name="data"></param>
    /// <param name="signature"></param>
    /// <returns></returns>
    public override bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        if(publicKey.Length != CompressedPublicKeyLength && publicKey.Length != UncompressedPublicKeyLength)
        {
            throw new ArgumentException($"Invalid public key length, has to be {CompressedPublicKeyLength} or {UncompressedPublicKeyLength} bytes", nameof(publicKey));
        }
        if(data.Length != MessageHashLength)
        {
            throw new ArgumentException($"Invalid data length, has to be a {MessageHashLength} byte hash", nameof(data));
        }
        if(signature.Length != NonRecoverableSignatureLength)
        {
            throw new ArgumentException($"Invalid signature length, has to be {NonRecoverableSignatureLength} bytes", nameof(signature));
        }

        Span<byte> parsedPublicKey = stackalloc byte[Secp256k1Native.UNSERIALIZED_PUBKEY_LENGTH];
        Span<byte> parsedSignature = stackalloc byte[Secp256k1Native.UNSERIALIZED_SIGNATURE_LENGTH];

        return _secp256k1.EcPubkeyParse(parsedPublicKey, publicKey)
            && _secp256k1.EcdsaSignatureParseCompact(parsedSignature, signature)
            && _secp256k1.EcdsaVerify(parsedSignature, data, parsedPublicKey);
    }
}
