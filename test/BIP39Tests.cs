using Keysmith.Net.BIP;
using System.Text;

namespace Keysmith.Net.Tests;

public class BIP39Tests
{
    private const string MNEMONIC = "ripple scissors kick mammal hire column oak again sun offer wealth tomorrow wagon turn fatal";

    // Expected seed of MNEMONIC with the passphrase NFKD("Ångström ﬁ"), computed with Python's unicodedata and hashlib.
    private const string NON_ASCII_PASSPHRASE_SEED = "E6E7F6F692185714C17DEF68921A5ED4FDF8907BCFA9134C22F579443BE06F34A64EE46E45D8A86316F26B0EBCBCB31F24ABD7CA5ED6A455B75763DA3CF4E178";

    // Normalization is a no-op when globalization invariant mode is enabled (DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1).
    private static readonly bool _isNormalizationSupported = "Å".Normalize(NormalizationForm.FormD).Length == 2;

    [Fact]
    public void Should_Derive_Correct_Key()
    {
        byte[] seed = BIP39.MnemonicToSeed(MNEMONIC);
        Assert.Equal(
            "354C22AEDB9A37407ADC61F657A6F00D10ED125EFA360215F36C6919ABD94D6DBC193A5F9C495E21EE74118661E327E84A5F5F11FA373EC33B80897D4697557D",
            Convert.ToHexString(seed)
        );
    }

    [Fact]
    public void Should_Reject_Empty_Mnemonic()
        => Assert.Throws<ArgumentException>("mnemonic", static () => BIP39.MnemonicToSeed(""));

    [Theory]
    [InlineData(null, "", "mnemonic")]
    [InlineData(MNEMONIC, null, "passphrase")]
    public void Should_Reject_Null_Argument(string? mnemonic, string? passphrase, string parameterName)
        => Assert.Throws<ArgumentNullException>(parameterName, () => BIP39.MnemonicToSeed(mnemonic!, passphrase!));

    [Fact]
    public void TryMnemonicToSeed_Should_Reject_Invalid_Unicode()
    {
        Assert.SkipUnless(_isNormalizationSupported, "Unicode normalization is unavailable in globalization invariant mode.");

        const string UNPAIRED_SURROGATE = "\uD800";
        byte[] destination = new byte[64];
        Array.Fill(destination, (byte) 0xFF);

        Assert.False(BIP39.TryMnemonicToSeed(destination, UNPAIRED_SURROGATE));
        Assert.False(BIP39.TryMnemonicToSeed(destination, MNEMONIC, UNPAIRED_SURROGATE));
        Assert.All(destination, static value => Assert.Equal((byte) 0xFF, value));
    }

    [Fact]
    public void Should_Derive_Correct_Key_With_Ascii_Passphrase()
    {
        // Trezor reference vector, must work regardless of globalization invariant mode.
        const string ABANDON_MNEMONIC = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        const string EXPECTED_SEED = "C55257C360C07C72029AEBC1B53C05ED0362ADA38EAD3E3E9EFA3708E53495531F09A6987599D18264C1E1C92F2CF141630C7A3C4AB7C81B2F001698E7463B04";

        Assert.Equal(EXPECTED_SEED, Convert.ToHexString(BIP39.MnemonicToSeed(ABANDON_MNEMONIC, "TREZOR")));

        byte[] destination = new byte[64];
        Assert.True(BIP39.TryMnemonicToSeed(destination, ABANDON_MNEMONIC, "TREZOR"));
        Assert.Equal(EXPECTED_SEED, Convert.ToHexString(destination));
    }

    [Theory]
    [InlineData("Ångström ﬁ")]
    [InlineData("Ångström ﬁ")]
    [InlineData("Ångström fi")]
    public void Should_Normalize_Non_Ascii_Passphrase(string passphrase)
    {
        Assert.SkipUnless(_isNormalizationSupported, "Unicode normalization is unavailable in globalization invariant mode.");

        Assert.Equal(NON_ASCII_PASSPHRASE_SEED, Convert.ToHexString(BIP39.MnemonicToSeed(MNEMONIC, passphrase)));

        byte[] destination = new byte[64];
        Assert.True(BIP39.TryMnemonicToSeed(destination, MNEMONIC, passphrase));
        Assert.Equal(NON_ASCII_PASSPHRASE_SEED, Convert.ToHexString(destination));
    }

    [Fact]
    public void MnemonicToSeed_Should_Reject_Invalid_Unicode()
    {
        Assert.SkipUnless(_isNormalizationSupported, "Unicode normalization is unavailable in globalization invariant mode.");

        const string UNPAIRED_SURROGATE = "\uD800";
        _ = Assert.Throws<ArgumentException>(static () => BIP39.MnemonicToSeed(UNPAIRED_SURROGATE));
        _ = Assert.Throws<ArgumentException>(static () => BIP39.MnemonicToSeed(MNEMONIC, UNPAIRED_SURROGATE));
    }

    [Theory]
    [InlineData(MNEMONIC + " ", "")]
    [InlineData(MNEMONIC, "Ångström")]
    [InlineData(MNEMONIC, "\uD800")]
    public void Should_Reject_Non_Ascii_Input_Without_Normalization(string mnemonic, string passphrase)
    {
        Assert.SkipWhen(_isNormalizationSupported, "Only applies in globalization invariant mode.");

        _ = Assert.Throws<PlatformNotSupportedException>(() => BIP39.MnemonicToSeed(mnemonic, passphrase));

        byte[] destination = new byte[64];
        Array.Fill(destination, (byte) 0xFF);

        _ = Assert.Throws<PlatformNotSupportedException>(() => BIP39.TryMnemonicToSeed(destination, mnemonic, passphrase));
        Assert.All(destination, static value => Assert.Equal((byte) 0xFF, value));
    }
}
