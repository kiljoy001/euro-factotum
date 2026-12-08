using System.Text;

namespace EuroFactotum.Core.Crypto;

/// <summary>
/// RFC 4648 base64url (unpadded) helpers used throughout EuroFactotum.
/// </summary>
public static class Base64Url
{
    /// <summary>Encodes bytes as unpadded base64url.</summary>
    public static string Encode(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            return string.Empty;
        }

        return Convert.ToBase64String(data)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
    }

    /// <summary>Encodes a UTF-8 string as unpadded base64url.</summary>
    public static string Encode(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return Encode(Encoding.UTF8.GetBytes(value));
    }

    /// <summary>Decodes unpadded base64url. Throws <see cref="FormatException"/> when malformed.</summary>
    public static byte[] Decode(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (value.Length == 0)
        {
            return Array.Empty<byte>();
        }

        var normalized = value.Replace('-', '+').Replace('_', '/');
        switch (normalized.Length % 4)
        {
            case 2:
                normalized += "==";
                break;
            case 3:
                normalized += "=";
                break;
            case 1:
                throw new FormatException("Invalid base64url length.");
        }

        return Convert.FromBase64String(normalized);
    }

    /// <summary>Attempts to decode unpadded base64url without throwing.</summary>
    public static bool TryDecode(string? value, out byte[] bytes)
    {
        try
        {
            bytes = value is null ? Array.Empty<byte>() : Decode(value);
            return value is not null;
        }
        catch (FormatException)
        {
            bytes = Array.Empty<byte>();
            return false;
        }
    }
}
