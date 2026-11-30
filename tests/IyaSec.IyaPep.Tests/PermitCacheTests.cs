// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

namespace IyaSec.IyaPep.Tests;

/// <summary>The central-mode Permit cache: a bounded LRU with a generation.</summary>
[Collection("Concurrency")]
public class PermitCacheTests
{
    const long Ms = 1_000_000;

    // Which of the keys the cache answers at nowNs. A hit makes the entry most
    // recently used, so a probe changes the ORDER but never the membership.
    static List<string> Present(PermitCache cache, long nowNs, params string[] keys) =>
        keys.Where(key => cache.Get(key, nowNs) is not null).ToList();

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
        // The hit on "a" leaves "b" the least recently used, so "d" evicts it.
        Assert.NotNull(cache.Get("a", 4 * Ms));
        Assert.True(cache.Put("d", Permit(), 5 * Ms, g));
        Assert.Equal(3, cache.Count);
        Assert.Null(cache.Get("b", 6 * Ms));
        // Probed in this order, "a" is now the least recently used ...
        Assert.Equal(new[] { "a", "c", "d" }, Present(cache, 6 * Ms, "a", "c", "d"));
        // ... until it is put again, which makes it the most recent: "e"
        // then evicts "c", and "a" stays.
        Assert.True(cache.Put("a", Permit(), 7 * Ms, g));
        Assert.Equal(3, cache.Count);
        Assert.True(cache.Put("e", Permit(), 8 * Ms, g));
        Assert.Equal(3, cache.Count);
        Assert.Equal(new[] { "a", "d", "e" }, Present(cache, 9 * Ms, "a", "b", "c", "d", "e"));
    }

    [Fact]
    public void The_lru_order_is_seen_through_the_pep_with_a_small_cap()
    {
        using Stub stub = new();
        PepConfig configuration = Support.CentralConfig(stub, "lru-order");
        configuration.PermitCacheMs = 60_000;
        configuration.PermitCacheMaxEntries = 3;
        Pep pep = Pep.Create(configuration);
        try
        {
            Access read = Support.On("read");
            int Evaluations() => stub.Count("/access/v1/evaluation");
            // True when the PEP answered from its cache: a hit is counted and
            // the stub PDP is not asked.
            bool Hit(string who)
            {
                int asked = Evaluations();
                long hits = pep.Status().PermitCacheHits;
                Assert.True(pep.Decide(Subject.User(who), read).IsPermit);
                bool hit = Evaluations() == asked;
                Assert.Equal(hit ? hits + 1 : hits, pep.Status().PermitCacheHits);
                return hit;
            }
            Assert.False(Hit("a"));
            Assert.False(Hit("b"));
            Assert.False(Hit("c"));
            Assert.Equal(3, pep.Status().PermitCacheEntries);
            // Touching "a" leaves "b" the least recently used ...
            Assert.True(Hit("a"));
            // ... so "d", past the cap, evicts "b" and nothing else.
            Assert.False(Hit("d"));
            Assert.Equal(3, pep.Status().PermitCacheEntries);
            Assert.True(Hit("c"));
            Assert.True(Hit("a"));
            Assert.True(Hit("d"));
            // Least to most recent is now c, a, d: "b" comes back and evicts
            // "c", and "a" and "d" still hit.
            Assert.False(Hit("b"));
            Assert.True(Hit("a"));
            Assert.True(Hit("d"));
            Assert.True(Hit("b"));
            Assert.False(Hit("c"));
            Assert.Equal(3, pep.Status().PermitCacheEntries);
            Assert.Equal(6, Evaluations());
        }
        finally
        {
            pep.Close();
        }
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
        // The sweep alone drops "mid": nothing has read it since it expired.
        cache.Sweep(160 * Ms);
        Assert.Equal(1, cache.Count);
        Assert.NotNull(cache.Get("new", 160 * Ms));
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
        // The hit makes "live" the least recently used: an eviction by
        // recency alone would take it.
        Assert.NotNull(cache.Get("expired", 10 * Ms));
        cache.Put("next", Permit(), 120 * Ms, g);
        Assert.Equal(2, cache.Count);
        Assert.Equal(new[] { "live", "next" }, Present(cache, 120 * Ms, "expired", "live", "next"));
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
        // Every entry the cache counts is one it answers for, once: the
        // recency list and the index agree.
        int count = cache.Count;
        string[] every = Enumerable.Range(0, 16)
            .SelectMany(t => Enumerable.Range(0, 200).Select(i => "k" + t + "-" + i)).ToArray();
        Assert.Equal(count, Present(cache, 4000 * Ms, every).Count);
        Assert.Equal(count, cache.Count);
    }
}
