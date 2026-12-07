// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

namespace IyaSec.IyaPep.Tests;

/// <summary>
/// Policy revisions (iya-sts #2352): a local PEP never installs a set older
/// than the one it holds, keeps the highest revision of each document, learns
/// a higher revision from a 304, reports it on the heartbeat, and keeps
/// working by sync token alone against a service that sends none. When the
/// service's revision really goes down (a restore, a memory store restarted),
/// three agreeing answers in a row are taken as the new floor.
/// </summary>
public class RevisionTests
{
    internal static JNode Orders(bool readAllowed, long? revision)
    {
        JNode row = Support.OrdersPolicy(readAllowed).Copy();
        if (revision is long value)
        {
            row.Set("revision", JNode.FromInt(value));
        }
        return row;
    }

    internal static PolicyReply Set(string token, long? revision, bool readAllowed, long? documentRevision) =>
        new(200, token, revision, new List<JNode> { Orders(readAllowed, documentRevision) });

    internal static void Reply(Stub stub, PolicyReply reply)
    {
        lock (stub.Script.Gate)
        {
            stub.Script.PolicyReplies.Enqueue(reply);
        }
    }

    [Fact]
    public void An_older_revision_arriving_after_a_newer_one_is_refused()
    {
        using Stub stub = Support.LocalStub();
        Pep pep = Pep.Create(Support.LocalConfig(stub, "rev-older"));
        try
        {
            Reply(stub, Set("p5", 5, true, 5));
            pep.PullNow();
            Reply(stub, Set("p4", 4, false, 4));
            pep.PullNow();
            Status status = pep.Status();
            Assert.Equal("p5", status.SyncToken);
            Assert.Equal<long?>(5, status.PolicyRevision);
            Assert.True(pep.Decide(Support.Alice(null), Support.On("read")).IsPermit, "the older set replaced the newer one");
            Assert.Equal(1, status.PolicySetsRefused);
            Assert.Equal(0, status.PullFailures);
            Assert.Equal("", status.LastError);
        }
        finally
        {
            pep.Close();
        }
    }

    [Fact]
    public void The_same_revision_under_a_new_token_is_installed_and_the_token_adopted()
    {
        using Stub stub = Support.LocalStub();
        Pep pep = Pep.Create(Support.LocalConfig(stub, "rev-same"));
        try
        {
            Reply(stub, Set("p5", 5, true, 5));
            pep.PullNow();
            // The service moves the token without a new revision for a change
            // that decides nothing (a description, an orphan mark).
            Reply(stub, Set("p5-described", 5, true, 5));
            pep.PullNow();
            Status status = pep.Status();
            Assert.Equal("p5-described", status.SyncToken);
            Assert.Equal<long?>(5, status.PolicyRevision);
            Assert.Equal(0, status.PolicySetsRefused);
            Assert.Equal("", status.LastError);
            // The next poll sends the adopted token and is answered 304.
            lock (stub.Script.Gate)
            {
                stub.Script.PolicyToken = "p5-described";
                stub.Script.PolicyRevision = 5;
            }
            pep.PullNow();
            List<Seen> pulls = stub.Seen("/xacml/pep/policies");
            Assert.Equal("\"p5-described\"", pulls[^1].Header("If-None-Match"));
            Assert.Equal("p5-described", pep.Status().SyncToken);
            Assert.True(pep.Decide(Support.Alice(null), Support.On("read")).IsPermit);
        }
        finally
        {
            pep.Close();
        }
    }

    [Fact]
    public void A_document_never_goes_back_to_a_lower_revision()
    {
        using Stub stub = Support.LocalStub();
        Pep pep = Pep.Create(Support.LocalConfig(stub, "rev-doc"));
        try
        {
            Reply(stub, Set("p5", 5, true, 5));
            pep.PullNow();
            // A higher repository revision, but the document at an older one.
            Reply(stub, Set("p6", 6, false, 3));
            pep.PullNow();
            Status status = pep.Status();
            Assert.Equal("p5", status.SyncToken);
            Assert.Equal<long?>(5, status.PolicyRevision);
            Assert.True(pep.Decide(Support.Alice(null), Support.On("read")).IsPermit);
            Assert.Equal(1, status.PolicySetsRefused);
        }
        finally
        {
            pep.Close();
        }
    }

    [Fact]
    public void A_304_with_a_higher_policy_revision_raises_it_and_a_lower_one_does_not_lower_it()
    {
        using Stub stub = Support.LocalStub();
        Pep pep = Pep.Create(Support.LocalConfig(stub, "rev-304"));
        try
        {
            Reply(stub, Set("p5", 5, true, 5));
            pep.PullNow();
            Reply(stub, new PolicyReply(304, "p5", 7));
            pep.PullNow();
            Assert.Equal<long?>(7, pep.Status().PolicyRevision);
            Assert.Equal("p5", pep.Status().SyncToken);
            Reply(stub, new PolicyReply(304, "p5", 6));
            pep.PullNow();
            Assert.Equal<long?>(7, pep.Status().PolicyRevision);
            // A set at 6 is now older than what is held.
            Reply(stub, Set("p6", 6, false, 6));
            pep.PullNow();
            Assert.Equal("p5", pep.Status().SyncToken);
            Assert.True(pep.Decide(Support.Alice(null), Support.On("read")).IsPermit);
        }
        finally
        {
            pep.Close();
        }
    }

    /// <summary>
    /// A restore from backup (or a memory store restarted) takes the service's
    /// revision DOWN with its policies. One such answer is refused, as a node a
    /// moment behind would be; after three in a row that agree on the revision
    /// and the token, the PEP takes the service's set and revision.
    /// </summary>
    [Fact]
    public void A_restored_lower_revision_is_adopted_after_three_agreeing_answers()
    {
        using Stub stub = Support.LocalStub();
        Pep pep = Pep.Create(Support.LocalConfig(stub, "rev-restore"));
        try
        {
            Reply(stub, Set("p9", 9, true, 9));
            pep.PullNow();
            for (int answer = 1; answer < 3; answer++)
            {
                Reply(stub, Set("r3", 3, false, 3));
                pep.PullNow();
                Assert.Equal("p9", pep.Status().SyncToken);
                Assert.Equal<long?>(9, pep.Status().PolicyRevision);
                Assert.True(pep.Decide(Support.Alice(null), Support.On("read")).IsPermit, "answer " + answer);
            }
            Reply(stub, Set("r3", 3, false, 3));
            pep.PullNow();
            Status status = pep.Status();
            Assert.Equal("r3", status.SyncToken);
            Assert.Equal<long?>(3, status.PolicyRevision);
            Assert.False(pep.Decide(Support.Alice(null), Support.On("read")).IsPermit, "the restored set is not enforced");
            Assert.Equal(2, status.PolicySetsRefused);
            Assert.Equal(0, status.PullFailures);
            Assert.Equal("", status.LastError);
            // The document revisions were replaced, not max()-merged: the
            // service's next change, at 4, installs at once.
            Reply(stub, Set("r4", 4, true, 4));
            pep.PullNow();
            Assert.Equal("r4", pep.Status().SyncToken);
            Assert.Equal<long?>(4, pep.Status().PolicyRevision);
            Assert.True(pep.Decide(Support.Alice(null), Support.On("read")).IsPermit);
            Assert.Equal(2, pep.Status().PolicySetsRefused);
        }
        finally
        {
            pep.Close();
        }
    }

    /// <summary>The same, when only the documents carry revisions.</summary>
    [Fact]
    public void A_restored_document_revision_is_adopted_after_three_agreeing_answers()
    {
        using Stub stub = Support.LocalStub();
        Pep pep = Pep.Create(Support.LocalConfig(stub, "rev-restore-doc"));
        try
        {
            Reply(stub, Set("p9", null, true, 9));
            pep.PullNow();
            for (int answer = 1; answer <= 3; answer++)
            {
                Assert.Equal("p9", pep.Status().SyncToken);
                Reply(stub, Set("r3", null, false, 3));
                pep.PullNow();
            }
            Assert.Equal("r3", pep.Status().SyncToken);
            Assert.False(pep.Decide(Support.Alice(null), Support.On("read")).IsPermit);
            Assert.Equal(2, pep.Status().PolicySetsRefused);
        }
        finally
        {
            pep.Close();
        }
    }

    /// <summary>
    /// The race guard holds: a stale answer between newer ones, or stale
    /// answers that do not agree with each other, never add up to three.
    /// </summary>
    [Fact]
    public void Stale_answers_that_do_not_agree_in_a_row_are_still_refused()
    {
        using Stub stub = Support.LocalStub();
        Pep pep = Pep.Create(Support.LocalConfig(stub, "rev-stale"));
        try
        {
            Reply(stub, Set("p9", 9, true, 9));
            pep.PullNow();
            for (int round = 0; round < 3; round++)
            {
                Reply(stub, Set("p8", 8, false, 8));
                pep.PullNow();
                Reply(stub, new PolicyReply(304, "p9", 9));
                pep.PullNow();
            }
            Reply(stub, Set("p8", 8, false, 8));
            pep.PullNow();
            Reply(stub, Set("p8-other", 8, false, 8));
            pep.PullNow();
            Reply(stub, Set("p8", 8, false, 8));
            pep.PullNow();
            Reply(stub, Set("p7", 7, false, 7));
            pep.PullNow();
            Status status = pep.Status();
            Assert.Equal("p9", status.SyncToken);
            Assert.Equal<long?>(9, status.PolicyRevision);
            Assert.True(pep.Decide(Support.Alice(null), Support.On("read")).IsPermit);
            Assert.Equal(7, status.PolicySetsRefused);
        }
        finally
        {
            pep.Close();
        }
    }

    /// <summary>A restore that changed no policy: the 304's lower revision is taken after three, and not before.</summary>
    [Fact]
    public void A_304_with_a_lower_policy_revision_lowers_it_only_after_three_agreeing_answers()
    {
        using Stub stub = Support.LocalStub();
        Pep pep = Pep.Create(Support.LocalConfig(stub, "rev-304-restore"));
        try
        {
            Reply(stub, Set("p9", 9, true, 9));
            pep.PullNow();
            for (int answer = 1; answer < 3; answer++)
            {
                Reply(stub, new PolicyReply(304, "p9", 4));
                pep.PullNow();
                Assert.Equal<long?>(9, pep.Status().PolicyRevision);
            }
            Reply(stub, new PolicyReply(304, "p9", 4));
            pep.PullNow();
            Assert.Equal<long?>(4, pep.Status().PolicyRevision);
            Assert.Equal("p9", pep.Status().SyncToken);
            Assert.True(pep.Decide(Support.Alice(null), Support.On("read")).IsPermit);
            // The service's next change is newer than the new floor, and the
            // document held above it does not refuse it.
            Reply(stub, Set("p5", 5, false, 5));
            pep.PullNow();
            Assert.Equal("p5", pep.Status().SyncToken);
            Assert.Equal<long?>(5, pep.Status().PolicyRevision);
            Assert.False(pep.Decide(Support.Alice(null), Support.On("read")).IsPermit);
            Assert.Equal(0, pep.Status().PolicySetsRefused);
        }
        finally
        {
            pep.Close();
        }
    }

    [Fact]
    public async Task The_heartbeat_carries_the_policy_revision_held_after_an_async_start()
    {
        using Stub stub = Support.LocalStub();
        lock (stub.Script.Gate)
        {
            stub.Script.PolicyToken = "p9";
            stub.Script.PolicyRevision = 9;
        }
        Pep pep = Pep.Create(Support.LocalConfig(stub, "rev-beat"));
        try
        {
            await pep.StartAsync();
            Assert.True(stub.WaitUntil(5, s => s.Count("/xacml/pep/heartbeat") >= 1));
            JNode beat = stub.Seen("/xacml/pep/heartbeat")[0].Json()!;
            Assert.Equal("p9", beat.Get("syncToken")!.Text);
            Assert.True(beat.Get("policyRevision") is { IsIntegral: true }, beat.Dump());
            Assert.Equal(9, (long)beat.Get("policyRevision")!.Int);
            Assert.Equal<long?>(9, pep.Status().PolicyRevision);
            Assert.True((await pep.DecideAsync(Support.Alice(null), Support.On("read"))).IsPermit);
        }
        finally
        {
            await pep.StopAsync();
        }
    }

    [Fact]
    public void A_service_that_sends_no_revisions_is_followed_by_its_token_as_before()
    {
        using Stub stub = Support.LocalStub();
        Pep pep = Pep.Create(Support.LocalConfig(stub, "rev-none"));
        try
        {
            pep.Start();
            Assert.True(stub.WaitUntil(5, s => s.Count("/xacml/pep/heartbeat") >= 1));
            JNode beat = stub.Seen("/xacml/pep/heartbeat")[0].Json()!;
            Assert.Null(beat.Get("policyRevision"));
            Assert.Null(pep.Status().PolicyRevision);
            // Any new token is installed, whatever it is, as before.
            Reply(stub, Set("p0", null, false, null));
            pep.PullNow();
            Assert.Equal("p0", pep.Status().SyncToken);
            Assert.False(pep.Decide(Support.Alice(null), Support.On("read")).IsPermit);
            Reply(stub, Set("p1", null, true, null));
            pep.PullNow();
            Assert.Equal("p1", pep.Status().SyncToken);
            Assert.True(pep.Decide(Support.Alice(null), Support.On("read")).IsPermit);
            Assert.Null(pep.Status().PolicyRevision);
            Assert.Equal(0, pep.Status().PolicySetsRefused);
        }
        finally
        {
            pep.Close();
        }
    }

    [Fact]
    public void A_503_with_retry_after_keeps_the_held_set_and_pulls_again_soon()
    {
        using Stub stub = Support.LocalStub();
        PepConfig configuration = Support.LocalConfig(stub, "rev-503");
        configuration.PollIntervalMs = 60_000;
        configuration.HeartbeatIntervalMs = 60_000;
        lock (stub.Script.Gate)
        {
            stub.Script.PolicyToken = "p5";
            stub.Script.PolicyRevision = 5;
        }
        Pep pep = Pep.Create(configuration);
        try
        {
            pep.Start();
            Reply(stub, new PolicyReply(503, "", null, null, new List<(string, string)> { ("Retry-After", "1") }));
            pep.PullNow();
            Status status = pep.Status();
            Assert.Equal("p5", status.SyncToken);
            Assert.Equal<long?>(5, status.PolicyRevision);
            Assert.True(pep.Decide(Support.Alice(null), Support.On("read")).IsPermit);
            Assert.Equal(1, status.PullsDeferred);
            Assert.Equal(0, status.PullFailures);
            Assert.Equal("", status.LastError);
            // The worker asks again after Retry-After, long before the
            // minute's poll, and finds the newer set.
            lock (stub.Script.Gate)
            {
                stub.Script.Policies.Clear();
                stub.Script.Policies.Add(Orders(false, 7));
                stub.Script.PolicyToken = "p7";
                stub.Script.PolicyRevision = 7;
            }
            Assert.True(stub.WaitUntil(6, _ => pep.Status().SyncToken == "p7"), "the deferred pull was not retried");
            Assert.Equal<long?>(7, pep.Status().PolicyRevision);
        }
        finally
        {
            pep.Close();
        }
    }
}

/// <summary>
/// Two pulls released together, one bringing revision N and one N-1, in
/// either order, over many rounds: the PEP always ends on N, through the
/// synchronous API and through the asynchronous one.
/// </summary>
[Collection("Concurrency")]
public class RevisionConcurrencyTests
{
    const int Rounds = 200;

    static void QueuePair(Stub stub, int round, long newer)
    {
        PolicyReply high = RevisionTests.Set("t" + newer, newer, true, newer);
        PolicyReply low = RevisionTests.Set("t" + (newer - 1), newer - 1, false, newer - 1);
        lock (stub.Script.Gate)
        {
            if (round % 2 == 0)
            {
                stub.Script.PolicyReplies.Enqueue(low);
                stub.Script.PolicyReplies.Enqueue(high);
            }
            else
            {
                stub.Script.PolicyReplies.Enqueue(high);
                stub.Script.PolicyReplies.Enqueue(low);
            }
        }
    }

    static void AssertOn(Pep pep, int round, long newer)
    {
        Status status = pep.Status();
        Assert.True("t" + newer == status.SyncToken, "round " + round + " ended on " + status.SyncToken);
        Assert.Equal<long?>(newer, status.PolicyRevision);
        Assert.True(pep.Decide(Support.Alice(null), Support.On("read")).IsPermit, "round " + round);
    }

    [Fact]
    public void Concurrency_parallel_installs_of_two_revisions_always_end_on_the_newer()
    {
        using Stub stub = Support.LocalStub();
        Pep pep = Pep.Create(Support.LocalConfig(stub, "rev-conc"));
        try
        {
            pep.PullNow();
            for (int round = 0; round < Rounds; round++)
            {
                long newer = 10 + 2L * round;
                QueuePair(stub, round, newer);
                using var barrier = new Barrier(2);
                var errors = new List<Exception>();
                var threads = Enumerable.Range(0, 2).Select(_ => new Thread(() =>
                {
                    barrier.SignalAndWait();
                    try
                    {
                        pep.PullNow();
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
                threads.ForEach(t => Assert.True(t.Join(TimeSpan.FromSeconds(30)), "a pull did not finish"));
                Assert.Empty(errors);
                AssertOn(pep, round, newer);
            }
        }
        finally
        {
            pep.Close();
        }
    }

    [Fact]
    public async Task Concurrency_an_async_start_and_a_pull_racing_with_two_revisions_end_on_the_newer()
    {
        using Stub stub = Support.LocalStub();
        Pep pep = Pep.Create(Support.LocalConfig(stub, "rev-conc-async"));
        try
        {
            pep.PullNow();
            for (int round = 0; round < Rounds / 4; round++)
            {
                long newer = 10 + 2L * round;
                QueuePair(stub, round, newer);
                using var barrier = new Barrier(2);
                Task starting = Task.Run(async () =>
                {
                    barrier.SignalAndWait();
                    await pep.StartAsync().ConfigureAwait(false);
                });
                Task pulling = Task.Run(() =>
                {
                    barrier.SignalAndWait();
                    pep.PullNow();
                });
                await Task.WhenAll(starting, pulling).WaitAsync(TimeSpan.FromSeconds(30));
                AssertOn(pep, round, newer);
                Assert.True((await pep.DecideAsync(Support.Alice(null), Support.On("read"))).IsPermit, "round " + round);
                await pep.StopAsync().WaitAsync(TimeSpan.FromSeconds(30));
            }
        }
        finally
        {
            await pep.StopAsync();
        }
    }
}
