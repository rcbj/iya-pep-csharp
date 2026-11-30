// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Numerics;
using System.Text;
using System.Text.Json;

namespace IyaSec.IyaPep;

/// <summary>JSON with insertion-order objects and compact text.</summary>
public sealed class JNode
{
    public enum Kind
    {
        Null,
        Bool,
        Int,
        Float,
        String,
        Array,
        Object,
    }

    public Kind Type { get; private set; }
    public bool Bool { get; private set; }
    public BigInteger Int { get; private set; }
    public double Float { get; private set; }
    public string Text { get; private set; } = "";
    public List<JNode> Items { get; } = new();
    public List<KeyValuePair<string, JNode>> Props { get; } = new();

    public static JNode Null() => new() { Type = Kind.Null };

    public static JNode FromBool(bool value) => new() { Type = Kind.Bool, Bool = value };

    public static JNode FromInt(BigInteger value) => new() { Type = Kind.Int, Int = value };

    public static JNode FromInt(long value) => FromInt(new BigInteger(value));

    public static JNode FromFloat(double value) => new() { Type = Kind.Float, Float = value };

    public static JNode FromString(string? value) => new() { Type = Kind.String, Text = value ?? "" };

    public static JNode Array(params JNode[] items)
    {
        var node = new JNode { Type = Kind.Array };
        node.Items.AddRange(items);
        return node;
    }

    public static JNode Object() => new() { Type = Kind.Object };

    public bool IsNull => Type == Kind.Null;
    public bool IsObject => Type == Kind.Object;
    public bool IsArray => Type == Kind.Array;
    public bool IsText => Type == Kind.String;
    public bool IsBool => Type == Kind.Bool;
    public bool IsIntegral => Type == Kind.Int;
    public bool IsNumber => Type is Kind.Int or Kind.Float;

    public JNode? Get(string name)
    {
        foreach (KeyValuePair<string, JNode> pair in Props)
        {
            if (pair.Key == name)
            {
                return pair.Value;
            }
        }
        return null;
    }

    public void Set(string name, JNode value)
    {
        for (int i = 0; i < Props.Count; i++)
        {
            if (Props[i].Key == name)
            {
                Props[i] = new KeyValuePair<string, JNode>(name, value);
                return;
            }
        }
        Props.Add(new KeyValuePair<string, JNode>(name, value));
    }

    public void Remove(string name)
    {
        for (int i = 0; i < Props.Count; i++)
        {
            if (Props[i].Key == name)
            {
                Props.RemoveAt(i);
                return;
            }
        }
    }

    public IEnumerable<string> Keys
    {
        get
        {
            foreach (KeyValuePair<string, JNode> pair in Props)
            {
                yield return pair.Key;
            }
        }
    }

    public static JNode? Parse(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return null;
        }
        try
        {
            using JsonDocument doc = JsonDocument.Parse(text);
            return FromElement(doc.RootElement);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    public static JNode FromElement(JsonElement element)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Null:
            case JsonValueKind.Undefined:
                return Null();
            case JsonValueKind.True:
                return FromBool(true);
            case JsonValueKind.False:
                return FromBool(false);
            case JsonValueKind.String:
                return FromString(element.GetString());
            case JsonValueKind.Number:
                string raw = element.GetRawText();
                if (IsIntegerLiteral(raw) && BigInteger.TryParse(raw, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out BigInteger integer))
                {
                    return FromInt(integer);
                }
                if (double.TryParse(raw, NumberStyles.Float, CultureInfo.InvariantCulture, out double number))
                {
                    return FromFloat(number);
                }
                return FromFloat(double.NaN);
            case JsonValueKind.Array:
                var array = Array();
                foreach (JsonElement item in element.EnumerateArray())
                {
                    array.Items.Add(FromElement(item));
                }
                return array;
            case JsonValueKind.Object:
                var obj = Object();
                foreach (JsonProperty prop in element.EnumerateObject())
                {
                    obj.Props.Add(new KeyValuePair<string, JNode>(prop.Name, FromElement(prop.Value)));
                }
                return obj;
            default:
                return Null();
        }
    }

    public JNode Copy()
    {
        var copy = new JNode { Type = Type, Bool = Bool, Int = Int, Float = Float, Text = Text };
        foreach (JNode item in Items)
        {
            copy.Items.Add(item.Copy());
        }
        foreach (KeyValuePair<string, JNode> pair in Props)
        {
            copy.Props.Add(new KeyValuePair<string, JNode>(pair.Key, pair.Value.Copy()));
        }
        return copy;
    }

    public string Dump()
    {
        var builder = new StringBuilder();
        Write(builder);
        return builder.ToString();
    }

    void Write(StringBuilder builder)
    {
        switch (Type)
        {
            case Kind.Null:
                builder.Append("null");
                break;
            case Kind.Bool:
                builder.Append(Bool ? "true" : "false");
                break;
            case Kind.Int:
                builder.Append(Int.ToString(CultureInfo.InvariantCulture));
                break;
            case Kind.Float:
                builder.Append(DumpFloat(Float));
                break;
            case Kind.String:
                builder.Append(JsonSerializer.Serialize(Text));
                break;
            case Kind.Array:
                builder.Append('[');
                for (int i = 0; i < Items.Count; i++)
                {
                    if (i > 0)
                    {
                        builder.Append(',');
                    }
                    Items[i].Write(builder);
                }
                builder.Append(']');
                break;
            default:
                builder.Append('{');
                for (int i = 0; i < Props.Count; i++)
                {
                    if (i > 0)
                    {
                        builder.Append(',');
                    }
                    builder.Append(JsonSerializer.Serialize(Props[i].Key));
                    builder.Append(':');
                    Props[i].Value.Write(builder);
                }
                builder.Append('}');
                break;
        }
    }

    public static string DumpFloat(double value)
    {
        if (double.IsNaN(value) || double.IsInfinity(value))
        {
            throw new InvalidOperationException("out of range float");
        }
        string text = value.ToString("R", CultureInfo.InvariantCulture);
        text = text.Replace('E', 'e');
        if (text.Contains('e', StringComparison.Ordinal))
        {
            int at = text.IndexOf('e');
            string exp = text[(at + 1)..];
            if (exp.Length > 0 && exp[0] != '+' && exp[0] != '-')
            {
                exp = "+" + exp;
            }
            if (exp.StartsWith('+') || exp.StartsWith('-'))
            {
                string digits = exp[1..];
                if (digits.Length >= 2 && digits[0] == '0')
                {
                    digits = digits.TrimStart('0');
                    if (digits.Length == 0)
                    {
                        digits = "0";
                    }
                }
                exp = exp[0] + digits;
            }
            text = text[..at] + "e" + exp;
        }
        if (!text.Contains('.') && !text.Contains('e'))
        {
            text += ".0";
        }
        return text;
    }

    static bool IsIntegerLiteral(string raw)
    {
        if (raw.Length == 0)
        {
            return false;
        }
        int i = raw[0] == '-' ? 1 : 0;
        if (i >= raw.Length)
        {
            return false;
        }
        for (; i < raw.Length; i++)
        {
            if (raw[i] < '0' || raw[i] > '9')
            {
                return false;
            }
        }
        return true;
    }

    public double AsDouble()
    {
        if (Type == Kind.Int)
        {
            return (double)Int;
        }
        if (Type == Kind.Float)
        {
            return Float;
        }
        return double.NaN;
    }

    public override string ToString() => Dump();
}
