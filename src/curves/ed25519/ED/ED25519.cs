using Keysmith.Net.EC;
using System.Security.Cryptography;

namespace Keysmith.Net.ED;

/// <summary>
/// <see href="https://neuromancer.sk/std/other/Ed25519" />
/// </summary>
public sealed class ED25519 : EdwardCurve
{
    /// <summary>
    /// Singleton instance of the ED25519 elliptic curve.
    /// </summary>
    public static readonly ED25519 Instance = new ED25519();

    /// <inheritdoc />
    public override int PrivateKeyLength => LibSodium.ED25519_SEED_BYTES;
    /// <inheritdoc />
    public override int PublicKeyLength => LibSodium.ED25519_PUBLIC_KEY_BYTES;
    /// <inheritdoc />
    public override int SignatureLength => LibSodium.ED25519_SIGNATURE_BYTES;

    /// <inheritdoc />
    protected override ReadOnlySpan<byte> NameBytes => "ed25519 seed"u8;

    // Every libsodium call goes through this singleton, so initializing here covers all of them
    private ED25519()
    {
        LibSodium.Initialize();
    }

    /// <inheritdoc />
    public override void MakePublicKey(ReadOnlySpan<byte> privateKey, Span<byte> destination)
    {
        if(privateKey.Length != PrivateKeyLength)
        {
            throw new ArgumentException($"Invalid private key length, has to be {PrivateKeyLength} bytes", nameof(privateKey));
        }
        if(destination.Length != PublicKeyLength)
        {
            throw new ArgumentException($"Invalid destination length, has to be {PublicKeyLength} bytes", nameof(destination));
        }

        Span<byte> secretKey = stackalloc byte[LibSodium.ED25519_SECRET_KEY_BYTES];

        try
        {
            LibSodium.ED25519SeedKeyPair(privateKey, destination, secretKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secretKey);
        }
    }

    /// <inheritdoc />
    protected override void SignInner(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> data, Span<byte> destination)
    {
        Span<byte> publicKey = stackalloc byte[LibSodium.ED25519_PUBLIC_KEY_BYTES];
        Span<byte> secretKey = stackalloc byte[LibSodium.ED25519_SECRET_KEY_BYTES];

        try
        {
            // Always derive the public key from the seed. Ed25519 nonces don't depend on the public key,
            // so signing the same message with a mismatched public key reveals the private scalar.
            LibSodium.ED25519SeedKeyPair(privateKey, publicKey, secretKey);
            LibSodium.ED25519SignDetached(secretKey, data, destination);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secretKey);
        }
    }

    /// <summary>
    /// Verifies a 64 byte Ed25519 signature over the given data using a 32 byte raw public key.
    /// Returns <c>false</c> for public keys that are not a valid point encoding.
    /// </summary>
    /// <param name="publicKey"></param>
    /// <param name="data"></param>
    /// <param name="signature"></param>
    /// <returns></returns>
    public override bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        if(publicKey.Length != PublicKeyLength)
        {
            throw new ArgumentException($"Invalid public key length, has to be {PublicKeyLength} bytes", nameof(publicKey));
        }
        if(signature.Length != SignatureLength)
        {
            throw new ArgumentException($"Invalid signature length, has to be {SignatureLength} bytes", nameof(signature));
        }
        //
        return LibSodium.ED25519VerifyDetached(publicKey, data, signature);
    }
}
