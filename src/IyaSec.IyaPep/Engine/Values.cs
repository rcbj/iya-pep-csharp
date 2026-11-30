// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Numerics;
using System.Text;

namespace IyaSec.IyaPep.Engine;

public enum Shape
{
    Date,
    Time,
    DateTime,
}

public sealed class Temporal
{
    public Shape Shape { get; }
    public int Year { get; }
    public int Month { get; }
    public int Day { get; }
    public int Hour { get; }
    public int Minute { get; }
    public double Second { get; }
    public int? Tz { get; }

    public Temporal(Shape shape, int year, int month, int day, int hour, int minute, double second, int? tz)
    {
        Shape = shape;
        Year = year;
        Month = month;
        Day = day;
        Hour = hour;
        Minute = minute;
        Second = second;
        Tz = tz;
    }

    public Temporal WithDate(int year, int month, int day) =>
        new(Shape, year, month, day, Hour, Minute, Second, Tz);

    public Temporal WithTime(int hour, int minute, double second) =>
        new(Shape, Year, Month, Day, hour, minute, second, Tz);
}

public sealed class Ports
{
    public int? Low { get; }
    public int? High { get; }

    public Ports(int? low, int? high)
    {
        Low = low;
        High = high;
    }

    public override bool Equals(object? obj) => obj is Ports other && Low == other.Low && High == other.High;

    public override int GetHashCode() => HashCode.Combine(Low, High);
}

public sealed class Rdn
{
    public string Attribute { get; }
    public string Value { get; }

    public Rdn(string attribute, string value)
    {
        Attribute = attribute;
        Value = value;
    }
}

public sealed class IpAddress
{
    public string Address { get; }
    public string? Mask { get; }
    public Ports Ports { get; }

    public IpAddress(string address, string? mask, Ports ports)
    {
        Address = address;
        Mask = mask;
        Ports = ports;
    }

    public override bool Equals(object? obj) =>
        obj is IpAddress other && Address == other.Address && Mask == other.Mask && Equals(Ports, other.Ports);

    public override int GetHashCode() => HashCode.Combine(Address, Mask, Ports);
}

public abstract class Value
{
}

public sealed class StrVal : Value
{
    public string Text { get; }

    public StrVal(string text) => Text = text;

    public override bool Equals(object? obj) => obj is StrVal other && Text == other.Text;

    public override int GetHashCode() => Text.GetHashCode();
}

public sealed class BoolVal : Value
{
    public bool Flag { get; }

    public BoolVal(bool value) => Flag = value;

    public override bool Equals(object? obj) => obj is BoolVal other && Flag == other.Flag;

    public override int GetHashCode() => Flag.GetHashCode();
}

public sealed class IntVal : Value
{
    public BigInteger Number { get; }

    public IntVal(BigInteger value) => Number = value;

    public override bool Equals(object? obj) => obj is IntVal other && Number == other.Number;

    public override int GetHashCode() => Number.GetHashCode();
}

public sealed class DoubleVal : Value
{
    public double Number { get; }

    public DoubleVal(double value) => Number = value;

    public override bool Equals(object? obj) => obj is DoubleVal other && Number.Equals(other.Number);

    public override int GetHashCode() => Number.GetHashCode();
}

public sealed class TemporalVal : Value
{
    public Temporal Temporal { get; }

    public TemporalVal(Temporal temporal) => Temporal = temporal;
}

public sealed class YearMonth : Value
{
    public int Months { get; }

    public YearMonth(int months) => Months = months;

    public override bool Equals(object? obj) => obj is YearMonth other && Months == other.Months;

    public override int GetHashCode() => Months;
}

public sealed class DayTime : Value
{
    public double Seconds { get; }

    public DayTime(double seconds) => Seconds = seconds;

    public override bool Equals(object? obj) => obj is DayTime other && Seconds.Equals(other.Seconds);

    public override int GetHashCode() => Seconds.GetHashCode();
}

public sealed class AnyUri : Value
{
    public string Text { get; }

    public AnyUri(string text) => Text = text;

    public override bool Equals(object? obj) => obj is AnyUri other && Text == other.Text;

    public override int GetHashCode() => Text.GetHashCode();
}

public sealed class HexVal : Value
{
    public byte[] Data { get; }

    public HexVal(byte[] data) => Data = data;

    public override bool Equals(object? obj) => obj is HexVal other && Data.AsSpan().SequenceEqual(other.Data);

    public override int GetHashCode() => Data.Length == 0 ? 0 : Data[0];
}

public sealed class Base64Val : Value
{
    public byte[] Data { get; }

    public Base64Val(byte[] data) => Data = data;

    public override bool Equals(object? obj) => obj is Base64Val other && Data.AsSpan().SequenceEqual(other.Data);

    public override int GetHashCode() => Data.Length == 0 ? 0 : Data[0];
}

public sealed class Rfc822 : Value
{
    public string Local { get; }
    public string Domain { get; }

    public Rfc822(string local, string domain)
    {
        Local = local;
        Domain = domain;
    }

    public override bool Equals(object? obj) => obj is Rfc822 other && Local == other.Local && Domain == other.Domain;

    public override int GetHashCode() => HashCode.Combine(Local, Domain);
}

public sealed class X500 : Value
{
    public List<Rdn> Rdns { get; }

    public X500(List<Rdn> rdns) => Rdns = rdns;
}

public sealed class DnsName : Value
{
    public string Host { get; }
    public Ports Ports { get; }

    public DnsName(string host, Ports ports)
    {
        Host = host;
        Ports = ports;
    }

    public override bool Equals(object? obj) => obj is DnsName other && Host == other.Host && Equals(Ports, other.Ports);

    public override int GetHashCode() => HashCode.Combine(Host, Ports);
}

public sealed class IpVal : Value
{
    public IpAddress Address { get; }

    public IpVal(IpAddress address) => Address = address;

    public override bool Equals(object? obj) => obj is IpVal other && Equals(Address, other.Address);

    public override int GetHashCode() => Address.GetHashCode();
}

public sealed class XPathVal : Value
{
    public string Text { get; }

    public XPathVal(string text) => Text = text;

    public override bool Equals(object? obj) => obj is XPathVal other && Text == other.Text;

    public override int GetHashCode() => Text.GetHashCode();
}

public static class Values
{
    public const int MaxYear = 999_999_999;
    public static readonly BigInteger I128Max = (BigInteger.One << 127) - 1;
    public static readonly BigInteger I128Min = -(BigInteger.One << 127);
    public const long LongMax = long.MaxValue;
    public const long LongMin = long.MinValue;

    public static string? TextOf(Value value) => value switch
    {
        StrVal s => s.Text,
        AnyUri u => u.Text,
        _ => null,
    };

    public static string CanonicalUri(string uri)
    {
        DataType kind = DataTypes.FromUri(uri);
        if (kind is DataType.DayTimeDuration or DataType.YearMonthDuration)
        {
            return kind.Uri() ?? uri;
        }
        return uri;
    }

    public static Value? Parse(DataType kind, string lexical)
    {
        string trimmed = lexical.Trim();
        if (kind == DataType.String)
        {
            return new StrVal(lexical);
        }
        if (kind == DataType.Boolean)
        {
            if (trimmed is "true" or "1")
            {
                return new BoolVal(true);
            }
            if (trimmed is "false" or "0")
            {
                return new BoolVal(false);
            }
            return null;
        }
        if (kind == DataType.Integer)
        {
            BigInteger? integer = ParseInteger(trimmed);
            return integer is null ? null : new IntVal(integer.Value);
        }
        if (kind == DataType.Double)
        {
            double? parsed = ParseDouble(trimmed);
            return parsed is null ? null : new DoubleVal(parsed.Value);
        }
        if (kind == DataType.Date)
        {
            Temporal? temporal = ParseTemporal(trimmed, Shape.Date);
            return temporal is null ? null : new TemporalVal(temporal);
        }
        if (kind == DataType.Time)
        {
            Temporal? temporal = ParseTemporal(trimmed, Shape.Time);
            return temporal is null ? null : new TemporalVal(temporal);
        }
        if (kind == DataType.DateTime)
        {
            Temporal? temporal = ParseTemporal(trimmed, Shape.DateTime);
            return temporal is null ? null : new TemporalVal(temporal);
        }
        if (kind == DataType.YearMonthDuration)
        {
            int? months = ParseYearMonth(trimmed);
            return months is null ? null : new YearMonth(months.Value);
        }
        if (kind == DataType.DayTimeDuration)
        {
            double? seconds = ParseDayTime(trimmed);
            return seconds is null ? null : new DayTime(seconds.Value);
        }
        if (kind == DataType.AnyUri)
        {
            return new AnyUri(trimmed);
        }
        if (kind == DataType.HexBinary)
        {
            byte[]? data = ParseHex(trimmed);
            return data is null ? null : new HexVal(data);
        }
        if (kind == DataType.Base64Binary)
        {
            byte[]? data = ParseBase64(lexical);
            return data is null ? null : new Base64Val(data);
        }
        if (kind == DataType.Rfc822Name)
        {
            return ParseRfc822(trimmed);
        }
        if (kind == DataType.X500Name)
        {
            List<Rdn>? rdns = ParseX500(trimmed);
            return rdns is null ? null : new X500(rdns);
        }
        if (kind == DataType.DnsName)
        {
            return ParseDns(trimmed);
        }
        if (kind == DataType.IpAddress)
        {
            return ParseIp(trimmed);
        }
        if (kind == DataType.XPathExpression)
        {
            return new XPathVal(trimmed);
        }
        return null;
    }

    public static string? Write(DataType kind, Value value)
    {
        if (kind is DataType.String or DataType.AnyUri)
        {
            return TextOf(value);
        }
        if (kind == DataType.Boolean)
        {
            return value is BoolVal b ? (b.Flag ? "true" : "false") : null;
        }
        if (kind == DataType.Integer)
        {
            return value is IntVal i ? i.Number.ToString(CultureInfo.InvariantCulture) : null;
        }
        if (kind == DataType.Double)
        {
            return value is DoubleVal d ? WriteDouble(d.Number) : null;
        }
        if (kind is DataType.Date or DataType.Time or DataType.DateTime)
        {
            return value is TemporalVal t ? WriteTemporal(t.Temporal) : null;
        }
        if (kind == DataType.YearMonthDuration)
        {
            return value is YearMonth y ? WriteYearMonth(y.Months) : null;
        }
        if (kind == DataType.DayTimeDuration)
        {
            return value is DayTime d ? WriteDayTime(d.Seconds) : null;
        }
        if (kind == DataType.HexBinary)
        {
            return value is HexVal h ? WriteHex(h.Data) : null;
        }
        if (kind == DataType.Base64Binary)
        {
            return value is Base64Val b ? EncodeBase64(b.Data) : null;
        }
        if (kind == DataType.Rfc822Name)
        {
            return value is Rfc822 r ? r.Local + "@" + r.Domain : null;
        }
        if (kind == DataType.X500Name)
        {
            return value is X500 x ? WriteX500(x.Rdns) : null;
        }
        if (kind == DataType.DnsName)
        {
            return value is DnsName d ? WriteHostPorts(d.Host, d.Ports) : null;
        }
        if (kind == DataType.IpAddress)
        {
            return value is IpVal ip ? WriteIp(ip.Address) : null;
        }
        if (kind == DataType.XPathExpression)
        {
            return value is XPathVal x ? x.Text : null;
        }
        return null;
    }

    public static bool Equal(Value left, Value right)
    {
        if (left is DoubleVal ld && right is DoubleVal rd)
        {
            return (double.IsNaN(ld.Number) && double.IsNaN(rd.Number)) || ld.Number == rd.Number;
        }
        if (left is TemporalVal lt && right is TemporalVal rt)
        {
            int? order = CompareTemporal(lt.Temporal, rt.Temporal);
            return order is not null && order == 0;
        }
        if (left is X500 lx && right is X500 rx)
        {
            return X500Equal(lx.Rdns, rx.Rdns);
        }
        return left.Equals(right);
    }

    public static int? Compare(Value left, Value right)
    {
        if (left is StrVal ls && right is StrVal rs)
        {
            return string.CompareOrdinal(ls.Text, rs.Text) switch
            {
                < 0 => -1,
                > 0 => 1,
                _ => 0,
            };
        }
        if (left is IntVal li && right is IntVal ri)
        {
            return li.Number.CompareTo(ri.Number);
        }
        if (left is DoubleVal ld && right is DoubleVal rd)
        {
            return PartialCompare(ld.Number, rd.Number);
        }
        if (left is TemporalVal lt && right is TemporalVal rt)
        {
            return CompareTemporal(lt.Temporal, rt.Temporal);
        }
        if (left is YearMonth ly && right is YearMonth ry)
        {
            return ly.Months.CompareTo(ry.Months);
        }
        if (left is DayTime ldt && right is DayTime rdt)
        {
            return PartialCompare(ldt.Seconds, rdt.Seconds);
        }
        return null;
    }

    public static bool X500Equal(List<Rdn> left, List<Rdn> right)
    {
        if (left.Count != right.Count)
        {
            return false;
        }
        for (int i = 0; i < left.Count; i++)
        {
            if (left[i].Attribute != right[i].Attribute
                || !left[i].Value.Equals(right[i].Value, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }
        return true;
    }

    public static bool FitsI128(BigInteger value) => value >= I128Min && value <= I128Max;

    public static bool IsDigit(char c) => c is >= '0' and <= '9';

    public static bool IsUnicodeSpace(int cp) =>
        cp is 0x09 or 0x0A or 0x0B or 0x0C or 0x0D or 0x20 or 0x85 or 0xA0 or 0x1680 or 0x2028 or 0x2029 or 0x202F or 0x205F or 0x3000
        || (cp >= 0x2000 && cp <= 0x200A);

    public static string TrimUnicode(string text)
    {
        int start = 0;
        int end = text.Length;
        while (start < end && IsUnicodeSpace(text[start]))
        {
            start++;
        }
        while (end > start && IsUnicodeSpace(text[end - 1]))
        {
            end--;
        }
        return text[start..end];
    }

    public static long? JsParseInt(string text)
    {
        int i = 0;
        while (i < text.Length && IsUnicodeSpace(text[i]))
        {
            i++;
        }
        int sign = 1;
        if (i < text.Length && text[i] == '-')
        {
            sign = -1;
            i++;
        }
        else if (i < text.Length && text[i] == '+')
        {
            i++;
        }
        int start = i;
        while (i < text.Length && IsDigit(text[i]))
        {
            i++;
        }
        if (i == start)
        {
            return null;
        }
        if (!BigInteger.TryParse(text.AsSpan(start, i - start), NumberStyles.None, CultureInfo.InvariantCulture, out BigInteger magnitude))
        {
            return null;
        }
        BigInteger value = sign < 0 ? -magnitude : magnitude;
        if (value > LongMax || value < LongMin)
        {
            return null;
        }
        return (long)value;
    }

    public static string WriteDouble(double v)
    {
        if (double.IsPositiveInfinity(v))
        {
            return "INF";
        }
        if (double.IsNegativeInfinity(v))
        {
            return "-INF";
        }
        if (double.IsNaN(v))
        {
            return "NaN";
        }
        if (v == Math.Floor(v) && Math.Abs(v) < 1e21)
        {
            if (v == 0.0)
            {
                return "0.0";
            }
            if (decimal.TryParse(Math.Abs(v).ToString("R", CultureInfo.InvariantCulture), NumberStyles.Float, CultureInfo.InvariantCulture, out decimal exact))
            {
                string body = decimal.Truncate(exact).ToString(CultureInfo.InvariantCulture);
                return (v < 0 ? "-" : "") + body + ".0";
            }
        }
        return JsNumber(v);
    }

    public static string WriteDayTime(double total)
    {
        string sign = total < 0.0 ? "-" : "";
        double rest = Math.Abs(total);
        double days = Math.Floor(rest / 86400.0);
        rest -= days * 86400.0;
        double hours = Math.Floor(rest / 3600.0);
        rest -= hours * 3600.0;
        double minutes = Math.Floor(rest / 60.0);
        rest -= minutes * 60.0;
        return sign + "P" + JsNumber(days) + "DT" + JsNumber(hours) + "H" + JsNumber(minutes) + "M" + JsNumber(rest) + "S";
    }

    public static string WriteTemporal(Temporal t)
    {
        string year;
        if (Math.Abs(t.Year) < 1000 && t.Year >= 0)
        {
            year = t.Year.ToString("D4", CultureInfo.InvariantCulture);
        }
        else if (t.Year < 0 && t.Year > -100)
        {
            string raw = t.Year.ToString(CultureInfo.InvariantCulture);
            year = new string('0', 4 - raw.Length) + raw;
        }
        else
        {
            year = t.Year.ToString(CultureInfo.InvariantCulture);
        }
        string seconds = (t.Second < 10.0 ? "0" : "") + JsNumber(t.Second);
        string date = year + "-" + t.Month.ToString("D2", CultureInfo.InvariantCulture) + "-" + t.Day.ToString("D2", CultureInfo.InvariantCulture);
        string time = t.Hour.ToString("D2", CultureInfo.InvariantCulture) + ":" + t.Minute.ToString("D2", CultureInfo.InvariantCulture) + ":" + seconds;
        string body = t.Shape switch
        {
            Shape.Date => date,
            Shape.Time => time,
            _ => date + "T" + time,
        };
        string zone;
        if (t.Tz is null)
        {
            zone = "";
        }
        else if (t.Tz == 0)
        {
            zone = "Z";
        }
        else
        {
            int absolute = Math.Abs(t.Tz.Value);
            zone = (t.Tz < 0 ? "-" : "+") + (absolute / 60).ToString("D2", CultureInfo.InvariantCulture) + ":" + (absolute % 60).ToString("D2", CultureInfo.InvariantCulture);
        }
        return body + zone;
    }

    public static string JsNumber(double v)
    {
        if (double.IsNaN(v))
        {
            return "NaN";
        }
        if (double.IsPositiveInfinity(v))
        {
            return "Infinity";
        }
        if (double.IsNegativeInfinity(v))
        {
            return "-Infinity";
        }
        if (v == 0.0)
        {
            return "0";
        }
        bool negative = v < 0;
        string repr = Math.Abs(v).ToString("R", CultureInfo.InvariantCulture);
        if (!decimal.TryParse(repr, NumberStyles.Float, CultureInfo.InvariantCulture, out decimal dec))
        {
            string fallback = repr.ToLowerInvariant().Replace("e", "e");
            return negative ? "-" + fallback : fallback;
        }
        DecimalParts(dec, out string raw, out int scale);
        if (raw == "0")
        {
            return "0";
        }
        int k = raw.Length;
        int exp = k - 1 - scale;
        int n = exp + 1;
        string body;
        if (k <= n && n <= 21)
        {
            body = raw + new string('0', n - k);
        }
        else if (0 < n && n <= 21)
        {
            body = raw[..n] + "." + raw[n..];
        }
        else if (-6 < n && n <= 0)
        {
            body = "0." + new string('0', -n) + raw;
        }
        else
        {
            int e = n - 1;
            string mark = e >= 0 ? "+" : "-";
            if (k == 1)
            {
                body = raw + "e" + mark + Math.Abs(e).ToString(CultureInfo.InvariantCulture);
            }
            else
            {
                body = raw[0] + "." + raw[1..] + "e" + mark + Math.Abs(e).ToString(CultureInfo.InvariantCulture);
            }
        }
        return negative ? "-" + body : body;
    }

    static void DecimalParts(decimal dec, out string raw, out int scale)
    {
        int[] bits = decimal.GetBits(dec);
        var coeff = new BigInteger((uint)bits[0])
            + (new BigInteger((uint)bits[1]) << 32)
            + (new BigInteger((uint)bits[2]) << 64);
        int sc = (bits[3] >> 16) & 0xFF;
        string digits = coeff.ToString(CultureInfo.InvariantCulture);
        string stripped = digits.TrimEnd('0');
        if (stripped.Length == 0)
        {
            stripped = "0";
        }
        int removed = digits.Length - stripped.Length;
        raw = stripped;
        scale = sc - removed;
    }

    public static string EncodeBase64(byte[] data)
    {
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        var outChars = new StringBuilder();
        int i = 0;
        while (i < data.Length)
        {
            int remaining = Math.Min(3, data.Length - i);
            int n = 0;
            for (int j = 0; j < remaining; j++)
            {
                n |= (data[i + j] & 0xFF) << (16 - 8 * j);
            }
            for (int j = 0; j < 4; j++)
            {
                if (j <= remaining)
                {
                    outChars.Append(alphabet[(n >> (18 - 6 * j)) & 63]);
                }
                else
                {
                    outChars.Append('=');
                }
            }
            i += 3;
        }
        return outChars.ToString();
    }

    public static int DivEuclid(int a, int b)
    {
        int q = a / b;
        int r = a % b;
        if (r < 0)
        {
            q -= Math.Sign(b);
        }
        return q;
    }

    public static int RemEuclid(int a, int b)
    {
        int r = a % b;
        if (r < 0)
        {
            r += Math.Abs(b);
        }
        return r;
    }

    public static int DaysFromCivil(int year, int month, int day)
    {
        int y = month <= 2 ? year - 1 : year;
        int era = DivEuclid(y, 400);
        int yoe = y - era * 400;
        int mp = (month + 9) % 12;
        int doy = (153 * mp + 2) / 5 + day - 1;
        int doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        return era * 146_097 + doe - 719_468;
    }

    public static (int Year, int Month, int Day) CivilFromDays(int days)
    {
        int z = days + 719_468;
        int era = DivEuclid(z, 146_097);
        int doe = z - era * 146_097;
        int yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        int doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        int mp = (5 * doy + 2) / 153;
        int day = doy - (153 * mp + 2) / 5 + 1;
        int month = mp < 10 ? mp + 3 : mp - 9;
        int year = yoe + era * 400 + (month <= 2 ? 1 : 0);
        return (year, month, day);
    }

    public static Temporal? AddMonths(Temporal t, int months)
    {
        int total;
        try
        {
            total = AddExact(AddExact(MulExact(t.Year, 12), t.Month - 1), months);
        }
        catch (OverflowException)
        {
            return null;
        }
        int year = DivEuclid(total, 12);
        if (Math.Abs(year) > MaxYear)
        {
            return null;
        }
        int month = RemEuclid(total, 12) + 1;
        int day = Math.Min(t.Day, DaysInMonth(year, month));
        return t.WithDate(year, month, day);
    }

    public static Temporal? AddSeconds(Temporal t, double seconds)
    {
        double date = t.Shape == Shape.Time ? 0.0 : (double)(DaysFromCivil(t.Year, t.Month, t.Day) * 86_400);
        double total = date + t.Hour * 3600.0 + t.Minute * 60.0 + t.Second + seconds;
        if (!double.IsFinite(total) || Math.Abs(total) > (double)MaxYear * 366.0 * 86_400.0)
        {
            return null;
        }
        double days = Math.Floor(total / 86_400.0);
        double rest = total - days * 86_400.0;
        double hour = Math.Floor(rest / 3600.0);
        rest -= hour * 3600.0;
        double minute = Math.Floor(rest / 60.0);
        double second = rest - minute * 60.0;
        var civil = CivilFromDays((int)days);
        return new Temporal(t.Shape, civil.Year, civil.Month, civil.Day, (int)hour, (int)minute, second, t.Tz);
    }

    public static Temporal NowTemporal(long seconds, Shape shape)
    {
        int days = DivEuclidLong(seconds, 86_400);
        int ofDay = RemEuclidLong(seconds, 86_400);
        var civil = CivilFromDays(days);
        var t = new Temporal(shape, civil.Year, civil.Month, civil.Day, ofDay / 3600, (ofDay % 3600) / 60, ofDay % 60, 0);
        if (shape == Shape.Date)
        {
            return t.WithTime(0, 0, 0);
        }
        if (shape == Shape.Time)
        {
            return t.WithDate(1970, 1, 1);
        }
        return t;
    }

    static int DivEuclidLong(long a, int b)
    {
        long q = a / b;
        long r = a % b;
        if (r < 0)
        {
            q -= Math.Sign(b);
        }
        return (int)q;
    }

    static int RemEuclidLong(long a, int b)
    {
        long r = a % b;
        if (r < 0)
        {
            r += Math.Abs(b);
        }
        return (int)r;
    }

    public static int AddExact(int a, int b)
    {
        long r = (long)a + b;
        if (r > LongMax || r < LongMin)
        {
            throw new OverflowException();
        }
        return (int)r;
    }

    public static int MulExact(int a, int b)
    {
        long r = (long)a * b;
        if (r > LongMax || r < LongMin)
        {
            throw new OverflowException();
        }
        return (int)r;
    }

    public static BigInteger DoubleToInteger(double t)
    {
        if (t == 0.0)
        {
            return BigInteger.Zero;
        }
        long bits = BitConverter.DoubleToInt64Bits(t);
        int sign = bits < 0 ? -1 : 1;
        int exp = (int)((bits >> 52) & 0x7FF);
        ulong mant = (ulong)bits & 0xFFFFFFFFFFFFF;
        if (exp == 0)
        {
            return BigInteger.Zero;
        }
        mant |= 1UL << 52;
        int e = exp - 1023 - 52;
        BigInteger value = mant;
        if (e >= 0)
        {
            value <<= e;
        }
        else
        {
            value >>= -e;
        }
        return sign < 0 ? -value : value;
    }

    static BigInteger? ParseInteger(string text)
    {
        string digits = text.StartsWith('+') || text.StartsWith('-') ? text[1..] : text;
        if (!AllDigits(digits))
        {
            return null;
        }
        string body = text.StartsWith('+') ? text[1..] : text;
        if (!BigInteger.TryParse(body, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out BigInteger value))
        {
            return null;
        }
        return FitsI128(value) ? value : null;
    }

    static double? ParseDouble(string text)
    {
        if (text is "INF" or "+INF")
        {
            return double.PositiveInfinity;
        }
        if (text == "-INF")
        {
            return double.NegativeInfinity;
        }
        if (text == "NaN")
        {
            return double.NaN;
        }
        string body = text.StartsWith('+') || text.StartsWith('-') ? text[1..] : text;
        int expAt = IndexOfExponent(body);
        string mantissa = expAt < 0 ? body : body[..expAt];
        string? exponent = expAt < 0 ? null : body[(expAt + 1)..];
        int dot = mantissa.IndexOf('.');
        bool mantissaOk;
        if (dot < 0)
        {
            mantissaOk = AllDigits(mantissa);
        }
        else
        {
            string whole = mantissa[..dot];
            string fraction = mantissa[(dot + 1)..];
            mantissaOk = (AllDigits(whole) && (fraction.Length == 0 || AllDigits(fraction))) || (whole.Length == 0 && AllDigits(fraction));
        }
        bool exponentOk = exponent is null || AllDigits(StripSign(exponent));
        if (!(mantissaOk && exponentOk))
        {
            return null;
        }
        string java = JavaDouble(text);
        if (!double.TryParse(java, NumberStyles.Float, CultureInfo.InvariantCulture, out double parsed))
        {
            return null;
        }
        return parsed;
    }

    static string JavaDouble(string text)
    {
        string head = text.StartsWith('+') || text.StartsWith('-') ? text[1..] : text;
        int exp = IndexOfExponent(head);
        int absolute = exp < 0 ? -1 : exp + (text.StartsWith('+') || text.StartsWith('-') ? 1 : 0);
        string mantissa = absolute < 0 ? text : text[..absolute];
        string exponent = absolute < 0 ? "" : text[absolute..];
        if (mantissa.EndsWith('.'))
        {
            mantissa += "0";
        }
        return mantissa + exponent;
    }

    static int IndexOfExponent(string body)
    {
        int e = body.IndexOf('e');
        int big = body.IndexOf('E');
        if (e < 0)
        {
            return big;
        }
        if (big < 0)
        {
            return e;
        }
        return Math.Min(e, big);
    }

    static string StripSign(string text) => text.StartsWith('+') || text.StartsWith('-') ? text[1..] : text;

    static bool AllDigits(string text) => text.Length > 0 && text.All(IsDigit);

    static (int Value, int Consumed)? DigitsN(string text, int n)
    {
        if (text.Length < n)
        {
            return null;
        }
        string head = text[..n];
        if (!AllDigits(head))
        {
            return null;
        }
        return (int.Parse(head, CultureInfo.InvariantCulture), n);
    }

    static int[]? ParseTimezone(string text)
    {
        if (text.Length == 0)
        {
            return new int?[] { null }.Select(x => x ?? int.MinValue).ToArray();
        }
        return null;
    }

    static int? ParseTimezoneValue(string text, out bool absent)
    {
        absent = false;
        if (text.Length == 0)
        {
            absent = true;
            return null;
        }
        if (text == "Z")
        {
            return 0;
        }
        int sign;
        if (text[0] == '+')
        {
            sign = 1;
        }
        else if (text[0] == '-')
        {
            sign = -1;
        }
        else
        {
            return null;
        }
        var taken = DigitsN(text[1..], 2);
        if (taken is null)
        {
            return null;
        }
        int hours = taken.Value.Value;
        string rest = text[(1 + taken.Value.Consumed)..];
        if (!rest.StartsWith(':'))
        {
            return null;
        }
        taken = DigitsN(rest[1..], 2);
        if (taken is null || rest.Length != 1 + taken.Value.Consumed)
        {
            return null;
        }
        int minutes = taken.Value.Value;
        return sign * (hours * 60 + minutes);
    }

    static (int Year, int Month, int Day, string Tail)? ParseDatePart(string text)
    {
        bool negative = text.StartsWith('-');
        string rest = negative ? text[1..] : text;
        int yearLen = 0;
        while (yearLen < rest.Length && IsDigit(rest[yearLen]))
        {
            yearLen++;
        }
        if (yearLen < 4)
        {
            return null;
        }
        if (!int.TryParse(rest[..yearLen], NumberStyles.None, CultureInfo.InvariantCulture, out int year) || year > MaxYear)
        {
            return null;
        }
        rest = rest[yearLen..];
        if (!rest.StartsWith('-'))
        {
            return null;
        }
        var taken = DigitsN(rest[1..], 2);
        if (taken is null)
        {
            return null;
        }
        int month = taken.Value.Value;
        rest = rest[(1 + taken.Value.Consumed)..];
        if (!rest.StartsWith('-'))
        {
            return null;
        }
        taken = DigitsN(rest[1..], 2);
        if (taken is null)
        {
            return null;
        }
        int day = taken.Value.Value;
        int signed = negative ? -year : year;
        return (signed, month, day, rest[(1 + taken.Value.Consumed)..]);
    }

    static (int Hour, int Minute, double Second, string Tail)? ParseTimePart(string text)
    {
        var taken = DigitsN(text, 2);
        if (taken is null)
        {
            return null;
        }
        int hour = taken.Value.Value;
        string rest = text[taken.Value.Consumed..];
        if (!rest.StartsWith(':'))
        {
            return null;
        }
        taken = DigitsN(rest[1..], 2);
        if (taken is null)
        {
            return null;
        }
        int minute = taken.Value.Value;
        rest = rest[(1 + taken.Value.Consumed)..];
        if (!rest.StartsWith(':'))
        {
            return null;
        }
        rest = rest[1..];
        if (rest.Length < 2 || !AllDigits(rest[..2]))
        {
            return null;
        }
        int end = 2;
        if (rest.Length > 2 && rest[2] == '.')
        {
            int fraction = 0;
            int i = 3;
            while (i < rest.Length && IsDigit(rest[i]))
            {
                fraction++;
                i++;
            }
            if (fraction == 0)
            {
                return null;
            }
            end = 3 + fraction;
        }
        if (!double.TryParse(rest[..end], NumberStyles.Float, CultureInfo.InvariantCulture, out double second))
        {
            return null;
        }
        return (hour, minute, second, rest[end..]);
    }

    static Temporal? ParseTemporal(string text, Shape shape)
    {
        int year = 1970, month = 1, day = 1, hour = 0, minute = 0;
        double second = 0;
        string rest;
        if (shape == Shape.Date)
        {
            var part = ParseDatePart(text);
            if (part is null)
            {
                return null;
            }
            year = part.Value.Year;
            month = part.Value.Month;
            day = part.Value.Day;
            rest = part.Value.Tail;
        }
        else if (shape == Shape.Time)
        {
            var part = ParseTimePart(text);
            if (part is null)
            {
                return null;
            }
            hour = part.Value.Hour;
            minute = part.Value.Minute;
            second = part.Value.Second;
            rest = part.Value.Tail;
        }
        else
        {
            var date = ParseDatePart(text);
            if (date is null)
            {
                return null;
            }
            rest = date.Value.Tail;
            if (!rest.StartsWith('T'))
            {
                return null;
            }
            var time = ParseTimePart(rest[1..]);
            if (time is null)
            {
                return null;
            }
            year = date.Value.Year;
            month = date.Value.Month;
            day = date.Value.Day;
            hour = time.Value.Hour;
            minute = time.Value.Minute;
            second = time.Value.Second;
            rest = time.Value.Tail;
        }
        int? tz = ParseTimezoneValue(rest, out bool absent);
        if (tz is null && !absent)
        {
            return null;
        }
        if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 24 || minute > 59 || second >= 61.0)
        {
            return null;
        }
        return new Temporal(shape, year, month, day, hour, minute, second, absent ? null : tz);
    }

    static int? ParseYearMonth(string text)
    {
        bool negative = text.StartsWith('-');
        string rest = negative ? text[1..] : text;
        if (!rest.StartsWith('P'))
        {
            return null;
        }
        rest = rest[1..];
        int months = 0;
        bool any = false;
        foreach (var (mark, scale) in new[] { ('Y', 12), ('M', 1) })
        {
            int n = 0;
            while (n < rest.Length && IsDigit(rest[n]))
            {
                n++;
            }
            if (n > 0 && n < rest.Length && rest[n] == mark)
            {
                if (!int.TryParse(rest[..n], NumberStyles.None, CultureInfo.InvariantCulture, out int value))
                {
                    return null;
                }
                try
                {
                    months = AddExact(months, MulExact(value, scale));
                }
                catch (OverflowException)
                {
                    return null;
                }
                rest = rest[(n + 1)..];
                any = true;
            }
        }
        if (!any || rest.Length > 0)
        {
            return null;
        }
        return negative ? -months : months;
    }

    static double? ParseDayTime(string text)
    {
        bool negative = text.StartsWith('-');
        string rest = negative ? text[1..] : text;
        if (!rest.StartsWith('P'))
        {
            return null;
        }
        var holder = new string[] { rest[1..] };
        double seconds = 0;
        bool any = false;
        if (!TakeDuration(holder, 'D', 86400.0, false, ref seconds, ref any))
        {
            return null;
        }
        if (holder[0].StartsWith('T'))
        {
            if (holder[0].Length == 1)
            {
                return null;
            }
            holder[0] = holder[0][1..];
            if (!TakeDuration(holder, 'H', 3600.0, false, ref seconds, ref any)
                || !TakeDuration(holder, 'M', 60.0, false, ref seconds, ref any)
                || !TakeDuration(holder, 'S', 1.0, true, ref seconds, ref any))
            {
                return null;
            }
        }
        if (!any || holder[0].Length > 0)
        {
            return null;
        }
        return negative ? -seconds : seconds;
    }

    static bool TakeDuration(string[] rest, char unit, double scale, bool fraction, ref double seconds, ref bool any)
    {
        string s = rest[0];
        int n = 0;
        while (n < s.Length && IsDigit(s[n]))
        {
            n++;
        }
        if (n == 0)
        {
            return true;
        }
        int end = n;
        if (fraction && n < s.Length && s[n] == '.')
        {
            int f = 0;
            int i = n + 1;
            while (i < s.Length && IsDigit(s[i]))
            {
                f++;
                i++;
            }
            if (f == 0)
            {
                return true;
            }
            end = n + 1 + f;
        }
        if (end >= s.Length || s[end] != unit)
        {
            return true;
        }
        double value;
        if (fraction)
        {
            if (!double.TryParse(s[..end], NumberStyles.Float, CultureInfo.InvariantCulture, out value))
            {
                return false;
            }
        }
        else
        {
            if (!int.TryParse(s[..end], NumberStyles.None, CultureInfo.InvariantCulture, out int iv))
            {
                return false;
            }
            value = iv;
        }
        seconds += value * scale;
        any = true;
        rest[0] = s[(end + 1)..];
        return true;
    }

    static byte[]? ParseHex(string text)
    {
        if (text.Length % 2 != 0)
        {
            return null;
        }
        var outBytes = new byte[text.Length / 2];
        for (int i = 0; i < outBytes.Length; i++)
        {
            if (!int.TryParse(text.AsSpan(i * 2, 1), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out int hi)
                || !int.TryParse(text.AsSpan(i * 2 + 1, 1), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out int lo))
            {
                return null;
            }
            outBytes[i] = (byte)((hi << 4) | lo);
        }
        return outBytes;
    }

    static byte[]? ParseBase64(string lexical)
    {
        var stripped = new StringBuilder();
        foreach (char ch in lexical)
        {
            if (!IsUnicodeSpace(ch))
            {
                stripped.Append(ch);
            }
        }
        string text = stripped.ToString();
        if (text.Any(c => c > 127) || text.Length % 4 != 0)
        {
            return null;
        }
        int bodyLen = 0;
        for (int i = text.Length - 1; i >= 0; i--)
        {
            if (text[i] != '=')
            {
                bodyLen = i + 1;
                break;
            }
        }
        if (text.Length - bodyLen > 2)
        {
            return null;
        }
        var outBytes = new byte[bodyLen * 3 / 4];
        int written = 0;
        int buffer = 0;
        int bits = 0;
        for (int i = 0; i < bodyLen; i++)
        {
            int? sextet = Sextet(text[i]);
            if (sextet is null)
            {
                return null;
            }
            buffer = (buffer << 6) | sextet.Value;
            bits += 6;
            if (bits >= 8)
            {
                bits -= 8;
                outBytes[written] = (byte)((buffer >> bits) & 0xFF);
                written++;
                buffer &= (1 << bits) - 1;
            }
        }
        if (written != outBytes.Length)
        {
            return outBytes.AsSpan(0, written).ToArray();
        }
        return outBytes;
    }

    static int? Sextet(char b)
    {
        if (b is >= 'A' and <= 'Z')
        {
            return b - 'A';
        }
        if (b is >= 'a' and <= 'z')
        {
            return b - 'a' + 26;
        }
        if (b is >= '0' and <= '9')
        {
            return b - '0' + 52;
        }
        if (b == '+')
        {
            return 62;
        }
        if (b == '/')
        {
            return 63;
        }
        return null;
    }

    static bool HasSpaceOrAt(string text) => text.Any(c => c == '@' || IsUnicodeSpace(c));

    static Rfc822? ParseRfc822(string text)
    {
        int at = text.LastIndexOf('@');
        if (at <= 0 || at == text.Length - 1)
        {
            return null;
        }
        string local = text[..at];
        string domain = text[(at + 1)..];
        if (HasSpaceOrAt(local) || HasSpaceOrAt(domain))
        {
            return null;
        }
        return new Rfc822(local, domain.ToLowerInvariant());
    }

    static List<Rdn>? ParseX500(string text)
    {
        if (text.Length == 0)
        {
            return null;
        }
        var parts = new List<string>();
        var current = new StringBuilder();
        bool escaped = false;
        bool quoted = false;
        foreach (char ch in text)
        {
            if (escaped)
            {
                escaped = false;
            }
            else if (ch == '\\')
            {
                escaped = true;
            }
            else if (ch == '"')
            {
                quoted = !quoted;
            }
            else if (ch == ',' && !quoted)
            {
                parts.Add(current.ToString());
                current.Clear();
                continue;
            }
            current.Append(ch);
        }
        parts.Add(current.ToString());
        var rdns = new List<Rdn>();
        foreach (string part in parts)
        {
            string piece = part.Trim();
            int equals = piece.IndexOf('=');
            if (equals <= 0)
            {
                return null;
            }
            rdns.Add(new Rdn(piece[..equals].Trim().ToLowerInvariant(), piece[(equals + 1)..].Trim()));
        }
        return rdns;
    }

    static Ports? ParsePorts(string text)
    {
        if (text.Length == 0)
        {
            return new Ports(null, null);
        }
        int dash = text.IndexOf('-');
        if (dash < 0)
        {
            long? single = JsParseInt(text);
            if (single is null)
            {
                return null;
            }
            return new Ports((int)single.Value, (int)single.Value);
        }
        string left = text[..dash];
        string right = text[(dash + 1)..];
        int? low = left.Length == 0 ? null : (int?)JsParseInt(left);
        if (left.Length > 0 && JsParseInt(left) is null)
        {
            return null;
        }
        if (right.Length > 0 && JsParseInt(right) is null)
        {
            return null;
        }
        int? high = right.Length == 0 ? null : (int?)JsParseInt(right);
        return new Ports(low, high);
    }

    static DnsName? ParseDns(string text)
    {
        int colon = text.IndexOf(':');
        string host = colon < 0 ? text : text[..colon];
        string ports = colon < 0 ? "" : text[(colon + 1)..];
        if (host.Length == 0 || host.Any(c => IsUnicodeSpace(c)))
        {
            return null;
        }
        Ports? parsed = ParsePorts(ports);
        if (parsed is null)
        {
            return null;
        }
        return new DnsName(host.ToLowerInvariant(), parsed);
    }

    static IpVal? ParseIp(string text)
    {
        if (text.Length == 0)
        {
            return null;
        }
        string address;
        string rest;
        if (text.StartsWith('['))
        {
            int close = text.IndexOf(']');
            if (close < 0)
            {
                return null;
            }
            address = text[1..close];
            rest = text[(close + 1)..];
        }
        else
        {
            int colon = text.IndexOf(':');
            if (colon < 0)
            {
                address = text;
                rest = "";
            }
            else
            {
                address = text[..colon];
                rest = text[colon..];
            }
        }
        string? mask = null;
        int slash = address.IndexOf('/');
        if (slash >= 0)
        {
            mask = address[(slash + 1)..];
            address = address[..slash];
        }
        string portText = rest.StartsWith(':') ? rest[1..] : rest;
        Ports? ports = ParsePorts(portText);
        if (ports is null)
        {
            return null;
        }
        return new IpVal(new IpAddress(address.ToLowerInvariant(), mask, ports));
    }

    static string? WriteYearMonth(int months)
    {
        if (months == int.MinValue)
        {
            return null;
        }
        string sign = months < 0 ? "-" : "";
        int absolute = Math.Abs(months);
        return sign + "P" + (absolute / 12).ToString(CultureInfo.InvariantCulture) + "Y" + (absolute % 12).ToString(CultureInfo.InvariantCulture) + "M";
    }

    static string WriteHex(byte[] data) => string.Concat(data.Select(b => b.ToString("X2", CultureInfo.InvariantCulture)));

    static string WriteX500(List<Rdn> rdns) =>
        string.Join(",", rdns.Select(rdn => rdn.Attribute.ToUpperInvariant() + "=" + rdn.Value));

    static string WriteIp(IpAddress ip) => ip.Mask is { Length: > 0 } ? ip.Address + "/" + ip.Mask : ip.Address;

    static string WriteHostPorts(string host, Ports ports)
    {
        if (ports.Low is null && ports.High is null)
        {
            return host;
        }
        string low = ports.Low is null ? "" : ports.Low.Value.ToString(CultureInfo.InvariantCulture);
        if (ports.Low == ports.High)
        {
            return host + ":" + low;
        }
        string high = ports.High is null ? "" : ports.High.Value.ToString(CultureInfo.InvariantCulture);
        return host + ":" + low + "-" + high;
    }

    static int? PartialCompare(double x, double y)
    {
        if (double.IsNaN(x) || double.IsNaN(y))
        {
            return null;
        }
        if (x < y)
        {
            return -1;
        }
        if (x > y)
        {
            return 1;
        }
        return 0;
    }

    static double Instant(Temporal t, int assumed)
    {
        double seconds = 0;
        if (t.Shape != Shape.Time)
        {
            seconds += (double)(DaysFromCivil(t.Year, t.Month, t.Day) * 86_400);
        }
        seconds += t.Hour * 3600.0 + t.Minute * 60.0 + t.Second;
        int zone = t.Tz ?? assumed;
        seconds -= zone * 60.0;
        return seconds;
    }

    static int? CompareTemporal(Temporal a, Temporal b)
    {
        if ((a.Tz is null) == (b.Tz is null))
        {
            return PartialCompare(Instant(a, 0), Instant(b, 0));
        }
        int? east = PartialCompare(Instant(a, 14 * 60), Instant(b, 14 * 60));
        int? west = PartialCompare(Instant(a, -14 * 60), Instant(b, -14 * 60));
        if (east is null || west is null || east != west)
        {
            return null;
        }
        return east;
    }

    public static int DaysInMonth(int year, int month)
    {
        int[] lengths = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
        bool leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
        if (month == 2 && leap)
        {
            return 29;
        }
        int index = month - 1;
        if (index < 0)
        {
            index = 0;
        }
        else if (index > 11)
        {
            index = 11;
        }
        return lengths[index];
    }
}
