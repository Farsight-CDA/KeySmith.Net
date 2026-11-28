using Keysmith.Net.EC;
using NSec.Cryptography;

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
    public override int PrivateKeyLength => SignatureAlgorithm.Ed25519.PrivateKeySize;
    /// <inheritdoc />
    public override int PublicKeyLength => SignatureAlgorithm.Ed25519.PublicKeySize;
    /// <inheritdoc />
    public override int SignatureLength => SignatureAlgorithm.Ed25519.SignatureSize;

    /// <inheritdoc />
    protected override ReadOnlySpan<byte> NameBytes => "ed25519 seed"u8;

    private ED25519() { }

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

        Key key = null!;

        try
        {
            if(!Key.TryImport(SignatureAlgorithm.Ed25519, privateKey, KeyBlobFormat.RawPrivateKey, out key!))
            {
                throw new InvalidOperationException("Importing ed25519 private key failed");
            }

            if(!key.PublicKey.TryExport(KeyBlobFormat.RawPublicKey, destination, out int bytesWritten) || bytesWritten != destination.Length)
            {
                throw new InvalidOperationException("Exporting ed25519 public key failed");
            }
        }
        finally
        {
            key?.Dispose();
        }
    }

    /// <inheritdoc />
    protected override void SignInner(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> data, Span<byte> destination)
    {
        Key key = null!;

        try
        {
            if(!Key.TryImport(SignatureAlgorithm.Ed25519, privateKey, KeyBlobFormat.RawPrivateKey, out key!))
            {
                throw new InvalidOperationException("Importing ed25519 private key failed");
            }

            SignatureAlgorithm.Ed25519.Sign(key, data, destination);
        }
        finally
        {
            key?.Dispose();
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

        return PublicKey.TryImport(SignatureAlgorithm.Ed25519, publicKey, KeyBlobFormat.RawPublicKey, out var key)
            && SignatureAlgorithm.Ed25519.Verify(key!, data, signature);
    }
}
