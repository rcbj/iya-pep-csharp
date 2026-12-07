// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

namespace IyaSec.IyaPep;

/// <summary>
/// The central-mode Permit cache: a bounded LRU, safe for every thread of its
/// PEP. Get and put are O(1) (a dictionary over a linked list, under one
/// lock). A hit moves the entry to most-recently-used; an insert over the cap
/// evicts the least recently used. An expired entry is dropped when read, and
/// <see cref="Sweep"/> (on an insert, and on the PEP's tick) drops the rest.
///
/// Every <see cref="Clear"/> starts a new GENERATION. An evaluation remembers
/// the generation it began in, and <see cref="Put"/> refuses its Permit if a
/// clear (a policy event, a failing service) happened while it was in flight:
/// that Permit may already be stale.
/// </summary>
internal sealed class PermitCache
{
    readonly object _lock = new();
    // Most recently used first.
    readonly LinkedList<Entry> _order = new();
    // Oldest insertion first: the entries expire in this order (a hit does
    // not extend a Permit's life), so a sweep stops at the first live one.
    readonly LinkedList<Entry> _ages = new();
    readonly Dictionary<string, Entry> _index = new(StringComparer.Ordinal);
    readonly long _ttlNs;
    readonly long _capacity;
    long _generation;

    public PermitCache(long capacity, long ttlMs)
    {
        _capacity = Math.Max(1, capacity);
        _ttlNs = Math.Max(0, ttlMs) * 1_000_000;
    }

    public int Count
    {
        get
        {
            lock (_lock)
            {
                return _order.Count;
            }
        }
    }

    public long Generation
    {
        get
        {
            lock (_lock)
            {
                return _generation;
            }
        }
    }

    public Decision? Get(string key, long nowNs)
    {
        lock (_lock)
        {
            if (!_index.TryGetValue(key, out Entry? entry))
            {
                return null;
            }
            if (Expired(entry, nowNs))
            {
                Drop(entry);
                return null;
            }
            _order.Remove(entry.Recency);
            _order.AddFirst(entry.Recency);
            return entry.Decision.Copy();
        }
    }

    /// <summary>Caches a Permit unless the cache was cleared since <paramref name="generation"/>.</summary>
    public bool Put(string key, Decision decision, long nowNs, long generation)
    {
        lock (_lock)
        {
            if (generation != _generation)
            {
                return false;
            }
            if (_index.TryGetValue(key, out Entry? existing))
            {
                Drop(existing);
            }
            if (_order.Count >= _capacity)
            {
                SweepLocked(nowNs);
            }
            while (_order.Count >= _capacity)
            {
                EvictOldest();
            }
            var entry = new Entry(key, nowNs, decision.Copy());
            entry.Recency = _order.AddFirst(entry);
            entry.Age = _ages.AddLast(entry);
            _index[key] = entry;
            return true;
        }
    }

    public void Clear()
    {
        lock (_lock)
        {
            _order.Clear();
            _ages.Clear();
            _index.Clear();
            _generation++;
        }
    }

    public void Sweep(long nowNs)
    {
        lock (_lock)
        {
            SweepLocked(nowNs);
        }
    }

    void SweepLocked(long nowNs)
    {
        while (_ages.First is { } oldest && Expired(oldest.Value, nowNs))
        {
            Drop(oldest.Value);
        }
    }

    void EvictOldest()
    {
        if (_order.Last is { } coldest)
        {
            Drop(coldest.Value);
        }
    }

    void Drop(Entry entry)
    {
        _order.Remove(entry.Recency);
        _ages.Remove(entry.Age);
        _index.Remove(entry.Key);
    }

    bool Expired(Entry entry, long nowNs) => nowNs - entry.At >= _ttlNs;

    sealed class Entry
    {
        public string Key { get; }
        public long At { get; }
        public Decision Decision { get; }
        public LinkedListNode<Entry> Recency = null!;
        public LinkedListNode<Entry> Age = null!;

        public Entry(string key, long at, Decision decision)
        {
            Key = key;
            At = at;
            Decision = decision;
        }
    }
}
