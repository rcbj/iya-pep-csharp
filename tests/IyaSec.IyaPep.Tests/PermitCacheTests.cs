// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

namespace IyaSec.IyaPep.Tests;

/// <summary>The central-mode Permit cache: a bounded LRU with a generation.</summary>
[Collection("Concurrency")]
public class PermitCacheTests
{
    const long Ms = 1_000_000;

    // Most recently used first, read from the cache's own list.
    static List<string> Keys(PermitCache cache)
    {
        var order = (System.Collections.IEnumerable)typeof(PermitCache)
            .GetField("_order", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!.GetValue(cache)!;
        var keys = new List<string>();
        foreach (object entry in order)
        {
            keys.Add((string)entry.GetType().GetProperty("Key")!.GetValue(entry)!);
        }
        return keys;
    }

    static Decision Permit() => Decision.Permit(new List<Obligation>(), new List<Obligation>());

    static PepConfig Read(string members) => PepConfig.FromJson(
        "{\"name\":\"p\",\"assertionKey\":\"k\",\"mode\":\"central\"" + members + "}", "https://sts.example", "app");

    [Fact]
    public void PermitCacheMaxEntries_defaults_to_ten_thousand_and_is_held_to_its_range()
    {
        Assert.Equal(10_000, Read("").PermitCacheMaxEntries);
        Assert.Equal(1, Read(",\"permitCacheMaxEntries\":1").PermitCacheMaxEntries);
        Assert.Equal(1_000_000, Read(",\"permitCacheMaxEntries\":1000000").PermitCacheMaxEntries);
        Assert.Throws<PepException>(() => Read(",\"permitCacheMaxEntries\":0"));
        Assert.Throws<PepException>(() => Read(",\"permitCacheMaxEntries\":1000001"));
        Assert.Throws<PepException>(() => Read(",\"permitCacheMaxEntries\":-5"));
        Assert.Throws<PepException>(() => Read(",\"permitCacheMaxEntries\":100.0"));
        Assert.Throws<PepException>(() => Read(",\"permitCacheMaxEntries\":\"100\""));
        var direct = new PepConfig("p", Mode.Central, "k", "https://sts.example", "app") { PermitCacheMaxEntries = 0 };
        Assert.Throws<PepException>(direct.Validate);
    }

    [Fact]
    public void A_hit_is_most_recently_used_and_an_insert_over_the_cap_evicts_the_least()
    {
        var cache = new PermitCache(3, 60_000);
        long g = cache.Generation;
        Assert.True(cache.Put("a", Permit(), 1 * Ms, g));
        Assert.True(cache.Put("b", Permit(), 2 * Ms, g));
        Assert.True(cache.Put("c", Permit(), 3 * Ms, g));
        Assert.Equal(new[] { "c", "b", "a" }, Keys(cache));
        Assert.NotNull(cache.Get("a", 4 * Ms));
        Assert.Equal(new[] { "a", "c", "b" }, Keys(cache));
        Assert.True(cache.Put("d", Permit(), 5 * Ms, g));
        Assert.Equal(new[] { "d", "a", "c" }, Keys(cache));
        Assert.Null(cache.Get("b", 6 * Ms));
        Assert.True(cache.Put("c", Permit(), 7 * Ms, g));
        Assert.Equal(new[] { "c", "d", "a" }, Keys(cache));
        Assert.Equal(3, cache.Count);
    }

    [Fact]
    public void An_expired_permit_is_dropped_when_read_and_by_the_sweep()
    {
        var cache = new PermitCache(10, 100);
        long g = cache.Generation;
        cache.Put("old", Permit(), 0, g);
        cache.Put("mid", Permit(), 50 * Ms, g);
        cache.Put("new", Permit(), 90 * Ms, g);
        Assert.NotNull(cache.Get("old", 99 * Ms));
        Assert.Null(cache.Get("old", 100 * Ms));
        Assert.Equal(2, cache.Count);
        cache.Sweep(160 * Ms);
        Assert.Equal(new[] { "new" }, Keys(cache));
        cache.Sweep(190 * Ms);
        Assert.Equal(0, cache.Count);
    }

    [Fact]
    public void An_insert_at_the_cap_sweeps_the_expired_before_evicting_a_live_one()
    {
        var cache = new PermitCache(2, 100);
        long g = cache.Generation;
        cache.Put("expired", Permit(), 0, g);
        cache.Put("live", Permit(), 80 * Ms, g);
        Assert.NotNull(cache.Get("expired", 10 * Ms));
        cache.Put("next", Permit(), 120 * Ms, g);
        Assert.Equal(new[] { "next", "live" }, Keys(cache));
    }

    [Fact]
    public void A_put_from_before_a_clear_is_refused()
    {
        var cache = new PermitCache(10, 60_000);
        long before = cache.Generation;
        cache.Put("a", Permit(), 0, before);
        cache.Clear();
        Assert.Equal(0, cache.Count);
        Assert.False(cache.Put("b", Permit(), 1, before));
        Assert.Equal(0, cache.Count);
        Assert.True(cache.Put("b", Permit(), 1, cache.Generation));
    }

    [Fact]
    public void Concurrency_the_cap_holds_under_concurrent_inserts_reads_and_clears()
    {
        var cache = new PermitCache(64, 60_000);
        int over = 0;
        var errors = new List<Exception>();
        using var barrier = new Barrier(16);
        var threads = Enumerable.Range(0, 16).Select(t => new Thread(() =>
        {
            barrier.SignalAndWait();
            try
            {
                for (int i = 0; i < 4000; i++)
                {
                    long now = i * Ms;
                    cache.Put("k" + t + "-" + (i % 200), Permit(), now, cache.Generation);
                    cache.Get("k" + ((t + 1) % 16) + "-" + (i % 200), now);
                    if (i % 500 == 0 && t == 0)
                    {
                        cache.Clear();
                    }
                    if (i % 97 == 0)
                    {
                        cache.Sweep(now);
                    }
                    if (cache.Count > 64)
                    {
                        Interlocked.Increment(ref over);
                    }
                }
            }
            catch (Exception error)
            {
                lock (errors)
                {
                    errors.Add(error);
                }
            }
        })).ToList();
        threads.ForEach(t => t.Start());
        threads.ForEach(t => t.Join());
        Assert.Empty(errors);
        Assert.Equal(0, over);
        Assert.InRange(cache.Count, 1, 64);
        Assert.Equal(cache.Count, Keys(cache).Distinct().Count());
    }
}
