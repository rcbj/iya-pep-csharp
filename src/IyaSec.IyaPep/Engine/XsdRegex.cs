// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.RegularExpressions;

namespace IyaSec.IyaPep.Engine;

public static class XsdRegex
{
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
        translated.Append(")$");
        try
        {
            return new Regex(translated.ToString(), RegexOptions.ECMAScript | RegexOptions.Compiled, TimeSpan.FromSeconds(2));
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    public static bool Matches(Regex pattern, string subject)
    {
        return pattern.IsMatch(subject);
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
