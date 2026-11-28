using Keysmith.Net.BIP;

namespace Keysmith.Net.Tests;

public class BIP39Tests
{
    private const string MNEMONIC = "ripple scissors kick mammal hire column oak again sun offer wealth tomorrow wagon turn fatal";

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
        const string UNPAIRED_SURROGATE = "\uD800";
        byte[] destination = new byte[64];
        Array.Fill(destination, (byte) 0xFF);

        Assert.False(BIP39.TryMnemonicToSeed(destination, UNPAIRED_SURROGATE));
        Assert.False(BIP39.TryMnemonicToSeed(destination, MNEMONIC, UNPAIRED_SURROGATE));
        Assert.All(destination, static value => Assert.Equal((byte) 0xFF, value));
    }
}
