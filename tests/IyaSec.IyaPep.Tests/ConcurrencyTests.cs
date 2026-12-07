// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Reflection;

namespace IyaSec.IyaPep.Tests;

/// <summary>
/// The concurrency suite: one shared <see cref="Pep"/> used from many threads
/// at once, as a web application uses it. Every test starts its threads
/// together (a barrier) and repeats enough rounds to catch the race it
/// guards, and each keeps to a few seconds. The collection runs on its own,
/// so its load does not slow the timing tests of the other classes.
/// </summary>
[CollectionDefinition("Concurrency", DisableParallelization = true)]
public class ConcurrencyCollection
{
}

[Collection("Concurrency")]
public class ConcurrencyTests
{
    const int Threads = 16;

    // REFLECTION, READ-ONLY: that a Start racing a Stop leaves exactly one
    // worker thread, and that the stopped one has ended, cannot be seen from
    // outside. Status().Running says whether a worker is registered, not how
    // many threads are alive, and .NET cannot enumerate managed threads by
    // name. So the test reads the PEP's own worker and joins its thread; it
    // never writes to it.
    static Thread? WorkerThread(Pep pep)
    {
        object? worker = typeof(Pep).GetField("_worker", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(pep);
        return worker?.GetType().GetField("Thread")?.GetValue(worker) as Thread;
    }

    static void Together(int count, Action<int> body)
    {
        using var barrier = new Barrier(count);
        var errors = new List<Exception>();
        var threads = Enumerable.Range(0, count).Select(index => new Thread(() =>
        {
            barrier.SignalAndWait();
            try
            {
                body(index);
            }
            catch (Exception error)
            {
                lock (errors)
                {
                    errors.Add(error);
                }
            }
        }) { IsBackground = true }).ToList();
        threads.ForEach(t => t.Start());
        threads.ForEach(t => Assert.True(t.Join(TimeSpan.FromSeconds(30)), "a thread did not finish"));
        Assert.Empty(errors);
    }

    static Subject User(int n) => Subject.User("user-" + n);

    static bool Even(JNode body) =>
        body.Get("subject")?.Get("id") is { IsText: true } id && (id.Text![^1] - '0') % 2 == 0;

    [Fact]
    public void Concurrency_start_and_stop_race_neither_hangs_nor_leaves_two_workers()
    {
        using Stub stub = Support.LocalStub();
        for (int round = 0; round < 60; round++)
        {
            Pep pep = Pep.Create(Support.LocalConfig(stub, "conc-start-stop"));
            pep.Start();
            Thread old = WorkerThread(pep)!;
            using var go = new ManualResetEventSlim();
            Task stop = Task.Run(() => { go.Wait(); pep.Stop(); });
            Task start = Task.Run(() => { go.Wait(); pep.Start(); });
            go.Set();
            Assert.True(Task.WaitAll(new[] { stop, start }, 5000), "Start and Stop deadlocked in round " + round);
            Assert.True(old.Join(3000), "the stopped worker is still running in round " + round);
            Thread? now = WorkerThread(pep);
            Assert.Equal(now is not null, pep.Status().Running);
            pep.Close();
            Assert.True(now is null || now.Join(3000), "the last worker did not stop in round " + round);
            Assert.False(pep.Status().Running);
        }
    }

    [Fact]
    public async Task Concurrency_async_start_and_stop_race_neither_hangs_nor_leaves_two_workers()
    {
        using Stub stub = Support.LocalStub();
        for (int round = 0; round < 30; round++)
        {
            Pep pep = Pep.Create(Support.LocalConfig(stub, "conc-start-stop-async"));
            await pep.StartAsync();
            Thread old = WorkerThread(pep)!;
            Task both = Task.WhenAll(pep.StopAsync(), pep.StartAsync());
            Assert.Same(both, await Task.WhenAny(both, Task.Delay(5000)));
            Assert.True(old.Join(3000), "the stopped worker is still running in round " + round);
            Thread? now = WorkerThread(pep);
            await pep.StopAsync();
            Assert.True(now is null || now.Join(3000));
        }
    }

    [Fact]
    public void Concurrency_a_policy_event_during_an_evaluation_leaves_no_stale_permit()
    {
        using Stub stub = new();
        PepConfig configuration = Support.CentralConfig(stub, "conc-event");
        configuration.PermitCacheMs = 30_000;
        Pep pep = Pep.Create(configuration);
        try
        {
            Access access = Support.On("read");
            lock (stub.Script.Gate)
            {
                stub.Script.EvaluationDelays.Enqueue(600);
            }
            Task<Decision> inflight = Task.Run(() => pep.Decide(Support.Alice(null), access));
            Assert.True(stub.WaitUntil(5, s => s.Count("/access/v1/evaluation") == 1));
            lock (stub.Script.Gate)
            {
                stub.Script.EvaluationBody = Script.BoolDecision(false);
            }
            Assert.True(pep.OnPolicyEvent(JNode.Parse("{\"pep\":\"" + Support.Name + "\"}")));
            Assert.True(inflight.Result.IsPermit, "the in-flight caller gets the answer it was given");
            Assert.False(pep.Decide(Support.Alice(null), access).IsPermit, "a Permit from before the event was cached");
            Assert.Equal(0, pep.Status().PermitCacheHits);
        }
        finally
        {
            pep.Close();
        }
    }

    [Fact]
    public async Task Concurrency_a_policy_event_during_an_async_evaluation_leaves_no_stale_permit()
    {
        using Stub stub = new();
        PepConfig configuration = Support.CentralConfig(stub, "conc-event-async");
        configuration.PermitCacheMs = 30_000;
        Pep pep = Pep.Create(configuration);
        try
        {
            Access access = Support.On("read");
            lock (stub.Script.Gate)
            {
                stub.Script.EvaluationDelays.Enqueue(600);
            }
            Task<Decision> inflight = pep.DecideAsync(Support.Alice(null), access);
            Assert.True(stub.WaitUntil(5, s => s.Count("/access/v1/evaluation") == 1));
            lock (stub.Script.Gate)
            {
                stub.Script.EvaluationBody = Script.BoolDecision(false);
            }
            Assert.True(pep.OnPolicyEvent(JNode.Parse("{\"pep\":\"" + Support.Name + "\"}")));
            Assert.True((await inflight).IsPermit);
            Assert.False((await pep.DecideAsync(Support.Alice(null), access)).IsPermit);
        }
        finally
        {
            await pep.StopAsync();
        }
    }

    [Fact]
    public void Concurrency_a_service_failure_during_an_evaluation_leaves_no_stale_permit()
    {
        using Stub stub = new();
        PepConfig configuration = Support.CentralConfig(stub, "conc-failing");
        configuration.PermitCacheMs = 30_000;
        Pep pep = Pep.Create(configuration);
        try
        {
            Access access = Support.On("read");
            Assert.False(pep.Decide(Subject.User("warm-up"), Support.On("nothing")).Kind == DecisionKind.Unavailable);
            lock (stub.Script.Gate)
            {
                stub.Script.EvaluationDelays.Enqueue(800);
            }
            int before = stub.Count("/access/v1/evaluation");
            Task<Decision> inflight = Task.Run(() => pep.Decide(Support.Alice(null), access));
            Assert.True(stub.WaitUntil(5, s => s.Count("/access/v1/evaluation") == before + 1));
            lock (stub.Script.Gate)
            {
                stub.Script.EvaluationStatus = 500;
            }
            Assert.Equal(DecisionKind.Unavailable, pep.Decide(Support.Alice(null), access).Kind);
            Assert.True(inflight.Result.IsPermit);
            lock (stub.Script.Gate)
            {
                stub.Script.EvaluationStatus = 200;
                stub.Script.EvaluationBody = Script.BoolDecision(false);
            }
            Assert.False(pep.Decide(Support.Alice(null), access).IsPermit);
            Assert.False(pep.Decide(Support.Alice(null), access).IsPermit, "a Permit from before the failure was cached");
        }
        finally
        {
            pep.Close();
        }
    }

    [Fact]
    public void Concurrency_no_permit_survives_a_policy_event_under_load()
    {
        using Stub stub = new();
        PepConfig configuration = Support.CentralConfig(stub, "conc-event-load");
        configuration.PermitCacheMs = 30_000;
        Pep pep = Pep.Create(configuration);
        try
        {
            lock (stub.Script.Gate)
            {
                stub.Script.EvaluationDelayMs = 15;
            }
            int flipped = 0;
            long stale = 0;
            long afterwards = 0;
            var until = DateTime.UtcNow.AddMilliseconds(1200);
            Task flip = Task.Run(() =>
            {
                Thread.Sleep(400);
                lock (stub.Script.Gate)
                {
                    stub.Script.EvaluationBody = Script.BoolDecision(false);
                }
                pep.OnPolicyEvent(JNode.Parse("{\"pep\":\"" + Support.Name + "\"}"));
                Volatile.Write(ref flipped, 1);
            });
            Together(Threads, index =>
            {
                while (DateTime.UtcNow < until)
                {
                    bool began = Volatile.Read(ref flipped) == 1;
                    Decision decision = pep.Decide(User(index % 4), Support.On("read"));
                    if (began)
                    {
                        Interlocked.Increment(ref afterwards);
                        if (decision.IsPermit)
                        {
                            Interlocked.Increment(ref stale);
                        }
                    }
                }
            });
            flip.Wait();
            Assert.True(afterwards > 0);
            Assert.Equal(0, stale);
        }
        finally
        {
            pep.Close();
        }
    }

    [Fact]
    public void Concurrency_parallel_central_decides_each_get_their_own_subjects_answer()
    {
        using Stub stub = new();
        PepConfig configuration = Support.CentralConfig(stub, "conc-subjects");
        configuration.PermitCacheMs = 30_000;
        lock (stub.Script.Gate)
        {
            stub.Script.Decides = Even;
        }
        Pep pep = Pep.Create(configuration);
        try
        {
            long wrong = 0;
            long total = 0;
            Together(Threads, index =>
            {
                for (int i = 0; i < 60; i++)
                {
                    int n = (index * 7 + i) % 24;
                    Decision decision = pep.Decide(User(n), Support.On("read"));
                    Interlocked.Increment(ref total);
                    if (decision.Kind == DecisionKind.Unavailable || decision.IsPermit != (n % 2 == 0))
                    {
                        Interlocked.Increment(ref wrong);
                    }
                }
            });
            Assert.Equal(0, wrong);
            Status status = pep.Status();
            Assert.Equal(total, status.Decisions);
            Assert.True(status.PermitCacheHits > 0);
            Assert.True(status.PermitCacheEntries <= 12);
        }
        finally
        {
            pep.Close();
        }
    }

    [Fact]
    public async Task Concurrency_parallel_async_decides_each_get_their_own_subjects_answer()
    {
        using Stub stub = new();
        PepConfig configuration = Support.CentralConfig(stub, "conc-subjects-async");
        configuration.PermitCacheMs = 30_000;
        lock (stub.Script.Gate)
        {
            stub.Script.Decides = Even;
        }
        Pep pep = Pep.Create(configuration);
        try
        {
            // Sixteen in flight at a time: the stub serves a connection per
            // pool thread, and the point is concurrency, not a connection storm.
            using var window = new SemaphoreSlim(16);
            async Task<(int, Decision)> One(int i)
            {
                await window.WaitAsync();
                try
                {
                    return (i % 24, await pep.DecideAsync(User(i % 24), Support.On("read")));
                }
                finally
                {
                    window.Release();
                }
            }
            (int, Decision)[] answers = await Task.WhenAll(Enumerable.Range(0, 400).Select(One));
            foreach ((int n, Decision decision) in answers)
            {
                Assert.NotEqual(DecisionKind.Unavailable, decision.Kind);
                Assert.Equal(n % 2 == 0, decision.IsPermit);
            }
        }
        finally
        {
            await pep.StopAsync();
        }
    }

    [Fact]
    public void Concurrency_parallel_local_decides_with_pulls_each_get_their_own_answer()
    {
        using Stub stub = Support.LocalStub();
        Pep pep = Pep.Create(Support.LocalConfig(stub, "conc-local"));
        pep.Start();
        try
        {
            long wrong = 0;
            int stop = 0;
            Task puller = Task.Run(() =>
            {
                int n = 0;
                while (Volatile.Read(ref stop) == 0)
                {
                    lock (stub.Script.Gate)
                    {
                        stub.Script.PolicyToken = "p" + (++n);
                    }
                    pep.PullNow();
                }
            });
            Together(8, index =>
            {
                for (int i = 0; i < 150; i++)
                {
                    bool mfa = (i + index) % 2 == 0;
                    Decision decision = pep.Decide(mfa ? Support.AliceMfa() : Subject.User("bob"), Support.On("update"));
                    if (decision.Kind == DecisionKind.Unavailable || decision.IsPermit != mfa)
                    {
                        Interlocked.Increment(ref wrong);
                    }
                }
            });
            Volatile.Write(ref stop, 1);
            puller.Wait();
            Assert.Equal(0, wrong);
        }
        finally
        {
            pep.Close();
        }
    }

    [Fact]
    public void Concurrency_a_slow_pull_never_replaces_a_newer_policy()
    {
        using Stub stub = Support.LocalStub();
        Pep pep = Pep.Create(Support.LocalConfig(stub, "conc-pull-order"));
        try
        {
            lock (stub.Script.Gate)
            {
                stub.Script.PolicyDelays.Enqueue(800);
            }
            Task slow = Task.Run(pep.PullNow);
            Assert.True(stub.WaitUntil(5, s => s.Count("/xacml/pep/policies") == 1));
            lock (stub.Script.Gate)
            {
                stub.Script.PolicyToken = "p2";
            }
            Task fast = Task.Run(pep.PullNow);
            Task.WaitAll(slow, fast);
            Assert.Equal("p2", pep.Status().SyncToken);
        }
        finally
        {
            pep.Close();
        }
    }

    [Fact]
    public void Concurrency_concurrent_pulls_end_on_the_newest_policy()
    {
        using Stub stub = Support.LocalStub();
        Pep pep = Pep.Create(Support.LocalConfig(stub, "conc-pulls"));
        try
        {
            int counter = 0;
            string last = "";
            Together(6, _ =>
            {
                for (int i = 0; i < 25; i++)
                {
                    lock (stub.Script.Gate)
                    {
                        last = "p" + (++counter).ToString("D4");
                        stub.Script.PolicyToken = last;
                    }
                    pep.PullNow();
                }
            });
            Assert.Equal(last, pep.Status().SyncToken);
        }
        finally
        {
            pep.Close();
        }
    }

    [Fact]
    public void Concurrency_the_permit_cache_is_bounded()
    {
        using Stub stub = new();
        PepConfig configuration = Support.CentralConfig(stub, "conc-cap");
        configuration.PermitCacheMs = 60_000;
        configuration.PermitCacheMaxEntries = 20;
        Pep pep = Pep.Create(configuration);
        try
        {
            Together(8, index =>
            {
                for (int i = 0; i < 15; i++)
                {
                    Assert.True(pep.Decide(Subject.User("cap-" + index + "-" + i), Support.On("read")).IsPermit);
                }
            });
            int entries = pep.Status().PermitCacheEntries;
            Assert.InRange(entries, 1, 20);
        }
        finally
        {
            pep.Close();
        }
    }

    [Fact]
    public void Concurrency_the_back_channel_recycles_its_connections()
    {
        // REFLECTION, READ-ONLY: the pooled-connection lifetime is two
        // minutes, and a test cannot wait that long or see a connection
        // retired from outside (the stub sees a new connection only when the
        // handler has already dropped the old one, which also happens for
        // idle timeouts). So the test reads the handler the client was built
        // with and compares the one setting; it changes nothing. The proxy
        // and redirect settings are checked by behaviour instead
        // (ProxyTests, and the redirect test in CentralTests).
        Http http = Http.Create(null, 5);
        var client = (HttpClient)typeof(Http).GetField("_client", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(http)!;
        var handler = (SocketsHttpHandler)typeof(HttpMessageInvoker).GetField("_handler", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(client)!;
        Assert.Equal(TimeSpan.FromMinutes(2), Http.PooledConnectionLifetime);
        Assert.Equal(Http.PooledConnectionLifetime, handler.PooledConnectionLifetime);
    }

    [Fact]
    public void Concurrency_status_and_events_while_deciding_raise_nothing()
    {
        using Stub stub = new();
        PepConfig configuration = Support.CentralConfig(stub, "conc-status");
        configuration.PermitCacheMs = 30_000;
        Pep pep = Pep.Create(configuration);
        pep.Start();
        try
        {
            Together(8, index =>
            {
                for (int i = 0; i < 60; i++)
                {
                    switch ((index + i) % 4)
                    {
                        case 0:
                            pep.OnPolicyEvent(JNode.Parse("{\"pep\":\"" + Support.Name + "\"}"));
                            break;
                        case 1:
                            pep.Status();
                            break;
                        default:
                            Assert.NotEqual(DecisionKind.Unavailable, pep.Decide(User(i % 6), Support.On("read")).Kind);
                            break;
                    }
                }
            });
        }
        finally
        {
            pep.Close();
        }
    }
}
