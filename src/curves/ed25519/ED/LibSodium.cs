using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

// NuGet native assets are resolved through the app's deps.json, this only restricts the OS fallback search
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]

namespace Keysmith.Net.ED;

/// <summary>
/// Minimal bindings to the native libsodium library shipped by the <c>libsodium</c> NuGet package.
/// </summary>
internal static unsafe partial class LibSodium
{
    private const string LIBRARY_NAME = "libsodium";

    public const int ED25519_SEED_BYTES = 32;
    public const int ED25519_PUBLIC_KEY_BYTES = 32;
    public const int ED25519_SECRET_KEY_BYTES = 64;
    public const int ED25519_SIGNATURE_BYTES = 64;

    /// <summary>
    /// Initializes libsodium. Has to be called before any other method. Safe to call multiple times and concurrently.
    /// </summary>
    public static void Initialize()
    {
        if(sodium_init() < 0)
        {
            throw new InvalidOperationException("Initializing libsodium failed");
        }
    }

    /// <summary>
    /// Derives the public key and the 64 byte libsodium secret key (seed followed by public key) from a 32 byte seed.
    /// </summary>
    public static void ED25519SeedKeyPair(ReadOnlySpan<byte> seed, Span<byte> publicKey, Span<byte> secretKey)
    {
        fixed(byte* seedPtr = seed)
        fixed(byte* publicKeyPtr = publicKey)
        fixed(byte* secretKeyPtr = secretKey)
        {
            if(crypto_sign_ed25519_seed_keypair(publicKeyPtr, secretKeyPtr, seedPtr) != 0)
            {
                throw new InvalidOperationException("Deriving ed25519 key pair failed");
            }
        }
    }

    /// <summary>
    /// Signs data with a 64 byte libsodium secret key.
    /// The public key half of the secret key must be the one derived from its seed half, otherwise the private key can leak.
    /// </summary>
    public static void ED25519SignDetached(ReadOnlySpan<byte> secretKey, ReadOnlySpan<byte> data, Span<byte> signature)
    {
        Span<byte> detachedSignature = stackalloc byte[ED25519_SIGNATURE_BYTES];

        fixed(byte* secretKeyPtr = secretKey)
        fixed(byte* dataPtr = data)
        fixed(byte* signaturePtr = detachedSignature)
        {
            if(crypto_sign_ed25519_detached(signaturePtr, null, dataPtr, (ulong) data.Length, secretKeyPtr) != 0)
            {
                throw new InvalidOperationException("Signing with ed25519 failed");
            }
        }

        detachedSignature.CopyTo(signature);
    }

    /// <summary>
    /// Verifies a detached signature. Rejects non-canonical and small order public keys.
    /// </summary>
    public static bool ED25519VerifyDetached(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        fixed(byte* publicKeyPtr = publicKey)
        fixed(byte* dataPtr = data)
        fixed(byte* signaturePtr = signature)
        {
            return crypto_sign_ed25519_verify_detached(signaturePtr, dataPtr, (ulong) data.Length, publicKeyPtr) == 0;
        }
    }

    // libsodium exports cdecl functions, the platform default would be stdcall on Windows x86
    [LibraryImport(LIBRARY_NAME)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    private static partial int sodium_init();

    [LibraryImport(LIBRARY_NAME)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    private static partial int crypto_sign_ed25519_seed_keypair(byte* pk, byte* sk, byte* seed);

    [LibraryImport(LIBRARY_NAME)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    private static partial int crypto_sign_ed25519_detached(byte* sig, ulong* siglen, byte* m, ulong mlen, byte* sk);

    [LibraryImport(LIBRARY_NAME)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    private static partial int crypto_sign_ed25519_verify_detached(byte* sig, byte* m, ulong mlen, byte* pk);
}
