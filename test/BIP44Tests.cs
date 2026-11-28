using Keysmith.Net.BIP;
using Keysmith.Net.SLIP;

namespace Keysmith.Net.Tests;

public class BIP44Tests
{
    [Theory]
    [InlineData("m/44'/60'/0'/0/0", new uint[] { 44 + Slip10.HARDENED_OFFSET, 60 + Slip10.HARDENED_OFFSET, 0 + Slip10.HARDENED_OFFSET, 0, 0 })]
    [InlineData("m/44'/0'/0'/0/0", new uint[] { 44 + Slip10.HARDENED_OFFSET, 0 + Slip10.HARDENED_OFFSET, 0 + Slip10.HARDENED_OFFSET, 0, 0 })]
    [InlineData("m/44'/1'/0'/0/0", new uint[] { 44 + Slip10.HARDENED_OFFSET, 1 + Slip10.HARDENED_OFFSET, 0 + Slip10.HARDENED_OFFSET, 0, 0 })]
    [InlineData("m/44'/501'/0'/0'", new uint[] { 44 + Slip10.HARDENED_OFFSET, 501 + Slip10.HARDENED_OFFSET, 0 + Slip10.HARDENED_OFFSET, 0 + Slip10.HARDENED_OFFSET })]
    [InlineData("m/0/1/2/3/4", new uint[] { 0, 1, 2, 3, 4 })]
    [InlineData("m/0h/1h/2h", new uint[] { 0 + Slip10.HARDENED_OFFSET, 1 + Slip10.HARDENED_OFFSET, 2 + Slip10.HARDENED_OFFSET })]
    [InlineData("m/0H/1H/2H", new uint[] { 0 + Slip10.HARDENED_OFFSET, 1 + Slip10.HARDENED_OFFSET, 2 + Slip10.HARDENED_OFFSET })]
    [InlineData("m/44H/60'/0h/0/1", new uint[] { 44 + Slip10.HARDENED_OFFSET, 60 + Slip10.HARDENED_OFFSET, 0 + Slip10.HARDENED_OFFSET, 0, 1 })]
    [InlineData("m", new uint[] { })]
    public void Parse_Path_Should_Return_Correct_Indexes(string path, uint[] expected)
    {
        uint[] actual = BIP44.Parse(path);
        Assert.Equal(expected, actual);
    }

    [Theory]
    [InlineData("")]
    [InlineData("n/44'/60'/0'/0/0")]
    [InlineData("m/")]
    [InlineData("m//")]
    [InlineData("m/invalid")]
    [InlineData("m/2147483648")] // Exceeds uint.MaxValue / 2 (HARDENED_OFFSET)
    public void Parse_Path_Should_Throw_On_Invalid_Path(string path)
        => Assert.Throws<ArgumentException>(() => BIP44.Parse(path));

    [Theory]
    [MemberData(nameof(NonStrictNumericSegmentPaths))]
    public void Parse_Path_Should_Throw_On_Non_Strict_Numeric_Segment(string path)
        => Assert.Throws<ArgumentException>(() => BIP44.Parse(path));

    [Theory]
    [MemberData(nameof(NonStrictNumericSegmentPaths))]
    public void TryParse_Should_Return_False_On_Non_Strict_Numeric_Segment(string path)
    {
        Span<uint> destination = new uint[BIP44.GetPathLength(path)];
        bool success = BIP44.TryParse(path, destination, out int elementsWritten);

        Assert.False(success);
        Assert.Equal(0, elementsWritten);
    }

    public static TheoryData<string> NonStrictNumericSegmentPaths =>
    [
        "m/+44'/60'/0'/0/0",   // leading sign
        "m/44'/-0'/0'/0/0",    // negative sign
        "m/ 44'/60'/0'/0/0",   // leading whitespace
        "m/44 '/60'/0'/0/0",   // trailing whitespace before hardened marker
        "m/44'/60'/0'/0/0 ",   // trailing whitespace
        "m/44'/60'/0'/0/\t0",  // leading tab
        "m/1,000",             // thousands separator
        "m/0x2C",              // hex prefix
        "m/2C",                // hex digits
        "m/1e3",               // exponent
        "m/1.0",               // decimal point
        "m/1\0",               // trailing NUL
        "m/1\0'/2",            // NUL before hardened marker
        "m/٤٤'",               // Arabic-Indic digits
        "m/４４'",              // full-width digits
    ];

    [Theory]
    [InlineData("m/44'/60'/0'/0/0", 5)]
    [InlineData("m/0/1/2", 3)]
    [InlineData("m", 0)]
    public void Parse_To_Destination_Should_Succeed(string path, int expectedLength)
    {
        Span<uint> destination = new uint[expectedLength];
        BIP44.Parse(path, destination, out int elementsWritten);

        Assert.Equal(expectedLength, elementsWritten);
        uint[] expected = BIP44.Parse(path);
        for(int i = 0; i < expectedLength; i++)
        {
            Assert.Equal(expected[i], destination[i]);
        }
    }

    [Fact]
    public void Parse_To_Destination_Should_Throw_If_Destination_Too_Short()
    {
        string path = "m/44'/60'/0'/0/0";
        uint[] destinationArray = new uint[4];
        Assert.Throws<ArgumentException>("destination", () => BIP44.Parse(path, destinationArray, out _));
    }

    [Fact]
    public void Parse_To_Destination_Should_Throw_If_Destination_Too_Long()
    {
        string path = "m/44'/60'/0'/0/0";
        uint[] destinationArray = new uint[6];
        Assert.Throws<ArgumentException>("destination", () => BIP44.Parse(path, destinationArray, out _));
    }

    [Theory]
    [InlineData("")]
    [InlineData("n/44'/60'/0'/0/0")]
    [InlineData("m/")]
    [InlineData("m//")]
    [InlineData("m/invalid")]
    [InlineData("m/2147483648")]
    public void Parse_To_Destination_Should_Throw_On_Invalid_Path(string path)
    {
        uint[] destinationArray = new uint[BIP44.GetPathLength(path)];
        Assert.Throws<ArgumentException>(nameof(path), () => BIP44.Parse(path, destinationArray, out _));
    }

    [Theory]
    [InlineData("m/44'/60'/0'/0/0", true)]
    [InlineData("m/0/1/2", true)]
    [InlineData("m/44H/60H/0H/0/0", true)]
    [InlineData("m", true)]
    [InlineData("n/44'/60'/0'/0/0", false)]
    [InlineData("m/invalid", false)]
    public void TryParse_Should_Return_Expected_Result(string path, bool expectedSuccess)
    {
        int pathLength = path == "m" ? 0 : path.Split('/').Length - 1;
        Span<uint> destination = new uint[pathLength];
        bool success = BIP44.TryParse(path, destination, out int elementsWritten);

        Assert.Equal(expectedSuccess, success);
        if(expectedSuccess)
        {
            Assert.Equal(pathLength, elementsWritten);
        }
    }

    [Fact]
    public void TryParse_Should_Return_False_If_Destination_Too_Short()
    {
        string path = "m/44'/60'/0'/0/0";
        Span<uint> destination = new uint[4];
        bool success = BIP44.TryParse(path, destination, out _);
        Assert.False(success);
    }

    [Fact]
    public void Path_Builders_Should_Accept_Max_Valid_Index()
    {
        const uint MAX_INDEX = Slip10.HARDENED_OFFSET - 1;

        Assert.Equal($"m/44'/60'/0'/0/{MAX_INDEX}", BIP44.Ethereum(MAX_INDEX));
        Assert.Equal($"m/44'/118'/0'/0/{MAX_INDEX}", BIP44.Cosmos(MAX_INDEX));
        Assert.Equal($"m/44'/501'/{MAX_INDEX}'/0'", BIP44.Solana(MAX_INDEX));
    }

    [Theory]
    [InlineData(Slip10.HARDENED_OFFSET)]
    [InlineData(UInt32.MaxValue)]
    public void Path_Builders_Should_Throw_On_Index_Out_Of_Range(uint accountIndex)
    {
        Assert.Throws<ArgumentOutOfRangeException>(nameof(accountIndex), () => BIP44.Ethereum(accountIndex));
        Assert.Throws<ArgumentOutOfRangeException>(nameof(accountIndex), () => BIP44.Cosmos(accountIndex));
        Assert.Throws<ArgumentOutOfRangeException>(nameof(accountIndex), () => BIP44.Solana(accountIndex));
    }
}
