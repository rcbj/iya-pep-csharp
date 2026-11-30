// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.RegularExpressions;

namespace IyaSec.IyaPep.Engine;

/// <summary>
/// XML Schema regular expressions, translated for .NET.
/// <list type="bullet">
/// <item>An XML Schema regex is anchored at both ends of the WHOLE string:
/// the pattern is wrapped as <c>^(?:…)\z</c>, so <c>bc</c> matches neither
/// <c>abcd</c> nor <c>"bc\n"</c> (<c>$</c> would accept a trailing newline).</item>
/// <item>The engine is <see cref="RegexOptions.NonBacktracking"/> without
/// <see cref="RegexOptions.ECMAScript"/>, so <c>\d</c> and <c>\w</c> are
/// Unicode classes, as in the Rust package's <c>regex</c> crate, and matching
/// is linear in the input.</item>
/// <item>A backreference, lookaround or any other construct the
/// non-backtracking engine cannot run is REFUSED, as the Rust package refuses
/// them (its engine has none): a refusal is an Indeterminate.</item>
/// <item>A match that times out is an Indeterminate processing error for
/// that expression, never an exception out of the decision.</item>
/// </list>
/// </summary>
public static class XsdRegex
{
    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(2);

    public static Regex? Compile(string pattern)
    {
        if (HasClassSubtraction(pattern))
        {
            return null;
        }
        var translated = new StringBuilder("^(?:");
        int i = 0;
        int length = pattern.Length;
        while (i < length)
        {
            char c = pattern[i];
            if (c != '\\')
            {
                translated.Append(c);
                i++;
                continue;
            }
            if (i + 1 >= length)
            {
                translated.Append('\\');
                break;
            }
            i++;
            char other = pattern[i];
            i++;
            if (other == 'i')
            {
                translated.Append("[A-Za-z_:]");
            }
            else if (other == 'I')
            {
                translated.Append("[^A-Za-z_:]");
            }
            else if (other == 'c')
            {
                translated.Append(@"[A-Za-z0-9_:\.\-]");
            }
            else if (other == 'C')
            {
                translated.Append(@"[^A-Za-z0-9_:\.\-]");
            }
            else
            {
                translated.Append('\\');
                translated.Append(other);
            }
        }
        translated.Append(@")\z");
        try
        {
            return new Regex(translated.ToString(), RegexOptions.NonBacktracking | RegexOptions.CultureInvariant, Timeout);
        }
        catch (ArgumentException)
        {
            return null;
        }
        catch (NotSupportedException)
        {
            // A backreference, lookaround, atomic group or conditional: the
            // non-backtracking engine cannot run it, and the Rust package's
            // engine has none of them either. Refused, never approximated.
            return null;
        }
    }

    public static bool Matches(Regex pattern, string subject)
    {
        try
        {
            return pattern.IsMatch(subject);
        }
        catch (RegexMatchTimeoutException)
        {
            throw Indet.Processing("the regular expression timed out");
        }
    }

    static bool HasClassSubtraction(string pattern)
    {
        int start = 0;
        while (start < pattern.Length)
        {
            if (pattern[start] != '[')
            {
                start++;
                continue;
            }
            int end = pattern.IndexOf(']', start + 1);
            if (end < 0)
            {
                end = pattern.Length;
            }
            if (pattern.Substring(start + 1, end - (start + 1)).Contains("-[", StringComparison.Ordinal))
            {
                return true;
            }
            start++;
        }
        return false;
    }
}
