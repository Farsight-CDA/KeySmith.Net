using Keysmith.Net.BIP;

namespace Keysmith.Net.Bench;

public static class TestData
{
    public const string MNEMONICS_12_WORDS = "donkey food slam vague mesh joy length ride sting kid media expand";
    public const string MNEMONICS_18_WORDS = "doctor laptop cube chair future furnace wrong biology sphere minimum monster torch yard outside surprise desk news twist";
    public const string MNEMONICS_24_WORDS = "trim answer dentist loud blur expand juice blade summer early catch gentle panel veteran another find emotion puzzle excite gentle sock dune desert multiply";

    public static readonly byte[] Seed_512B = BIP39.MnemonicToSeed(MNEMONICS_12_WORDS);
}
