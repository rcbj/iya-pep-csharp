// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Globalization;

namespace IyaSec.IyaPep;

/// <summary>Decision records a local PEP pushes to POST /admin-api/pep-audit.</summary>
public sealed class Records
{
    public const int Batch = 500;
    public const int Buffer = 10_000;

    readonly string _instance;
    readonly object _lock = new();
    readonly Queue<JNode> _queue = new();
    long _seq;
    int _dropped;
    int _shipped;

    public Records(string instance) => _instance = instance;

    public void Push(JNode? record)
    {
        JNode copied = record is null || !record.IsObject ? JNode.Object() : record.Copy();
        lock (_lock)
        {
            _seq++;
            copied.Set("seq", JNode.FromInt(_seq));
            copied.Set("at", JNode.FromString(NowRfc3339()));
            if (_queue.Count >= Buffer)
            {
                _queue.Dequeue();
                _dropped++;
            }
            _queue.Enqueue(copied);
        }
    }

    public int Queued()
    {
        lock (_lock)
        {
            return _queue.Count;
        }
    }

    public (int Shipped, int Dropped) Counts()
    {
        lock (_lock)
        {
            return (_shipped, _dropped);
        }
    }

    public int Ship(Credential credential, string url)
    {
        List<JNode> batch;
        lock (_lock)
        {
            batch = _queue.Take(Batch).Select(item => item.Copy()).ToList();
        }
        if (batch.Count == 0)
        {
            return 0;
        }
        JNode body = JNode.Object();
        body.Set("instance", JNode.FromString(_instance));
        JNode events = JNode.Array();
        events.Items.AddRange(batch);
        body.Set("events", events);
        Answer answer = credential.Call(Audience.Audit, "POST", url, "application/json", new List<Field>(), Body.JsonBody(body));
        if (answer.Status != 200)
        {
            string text = answer.Body ?? "";
            if (text.Length > 200)
            {
                text = text[..200];
            }
            throw new PepException("refused", url + " answered " + answer.Status + ": " + text);
        }
        JNode? json = answer.Json();
        long acknowledged = 0;
        if (json is { IsObject: true })
        {
            JNode? ack = json.Get("acknowledged");
            if (ack is { IsIntegral: true } && ack.Int >= 0)
            {
                acknowledged = (long)ack.Int;
            }
        }
        lock (_lock)
        {
            int before = _queue.Count;
            while (_queue.Count > 0)
            {
                JNode? seq = _queue.Peek().Get("seq");
                if (seq is not { IsIntegral: true } || seq.Int > acknowledged)
                {
                    break;
                }
                _queue.Dequeue();
            }
            int gone = before - _queue.Count;
            _shipped += gone;
            return gone;
        }
    }

    public static string NowRfc3339()
    {
        long millis = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        if (millis < 0)
        {
            millis = 0;
        }
        long secs = millis / 1000;
        int fraction = (int)(millis % 1000);
        int days = (int)(secs / 86_400);
        int rem = (int)(secs % 86_400);
        (int year, int month, int day) = CivilFromDays(days);
        return year.ToString("0000", CultureInfo.InvariantCulture) + "-"
            + month.ToString("00", CultureInfo.InvariantCulture) + "-"
            + day.ToString("00", CultureInfo.InvariantCulture) + "T"
            + (rem / 3600).ToString("00", CultureInfo.InvariantCulture) + ":"
            + ((rem % 3600) / 60).ToString("00", CultureInfo.InvariantCulture) + ":"
            + (rem % 60).ToString("00", CultureInfo.InvariantCulture) + "."
            + fraction.ToString("000", CultureInfo.InvariantCulture) + "Z";
    }

    public static (int Year, int Month, int Day) CivilFromDays(int days)
    {
        int z = days + 719_468;
        int era = z / 146_097;
        int doe = z - era * 146_097;
        int yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        int doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        int mp = (5 * doy + 2) / 153;
        int day = doy - (153 * mp + 2) / 5 + 1;
        int month = mp < 10 ? mp + 3 : mp - 9;
        int year = yoe + era * 400 + (month <= 2 ? 1 : 0);
        return (year, month, day);
    }
}
