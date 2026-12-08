using System.Text;

namespace EuroFactotum.Core.Crypto;

/// <summary>
/// Bitcoin-alphabet base58btc encoder, used for <c>did:key</c> multibase identifiers.
/// </summary>
public static class Base58
{
    private const string Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

    /// <summary>Encodes bytes using the base58btc alphabet.</summary>
    public static string Encode(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            return string.Empty;
        }

        var input = data.ToArray();
        var zeroes = 0;
        while (zeroes < input.Length && input[zeroes] == 0)
        {
            zeroes++;
        }

        // log(256) / log(58) ~= 1.365, so 2x input length is always enough.
        var buffer = new byte[input.Length * 2];
        var size = 0;

        for (var i = zeroes; i < input.Length; i++)
        {
            var carry = (int)input[i];
            var j = 0;
            for (var k = buffer.Length - 1; (carry != 0 || j < size) && k >= 0; k--, j++)
            {
                carry += 256 * buffer[k];
                buffer[k] = (byte)(carry % 58);
                carry /= 58;
            }

            size = j;
        }

        var sb = new StringBuilder(zeroes + size);
        sb.Append('1', zeroes);
        for (var i = buffer.Length - size; i < buffer.Length; i++)
        {
            sb.Append(Alphabet[buffer[i]]);
        }

        return sb.ToString();
    }
}
