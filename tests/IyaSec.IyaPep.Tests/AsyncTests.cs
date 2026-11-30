// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Diagnostics;

namespace IyaSec.IyaPep.Tests;

/// <summary>
/// StartAsync, DecideAsync and StopAsync: the counterparts of Rust's
/// start_async, decide_async and stop_async (src/pep.rs, the tokio feature).
/// </summary>
public class AsyncTests
{
    [Fact]
    public async Task Central_decide_async_answers_as_decide_does_and_fails_closed()
    {
        using Stub stub = new();
        lock (stub.Script.Gate)
        {
            stub.Script.TokenNonceFirst = true;
            stub.Script.Evaluations.Enqueue(new Scripted(200, JNode.Parse(
                "{\"decision\":true,\"context\":{\"obligations\":[{\"id\":\"o1\",\"type\":\"step-up\",\"properties\":{}}]}}")));
            stub.Script.Evaluations.Enqueue(new Scripted(200, JNode.Parse(
                "{\"decision\":false,\"context\":{\"reason_admin\":\"not the owner\"}}")));
            stub.Script.Evaluations.Enqueue(new Scripted(500, JNode.Parse("{\"error\":\"server_error\"}")));
            stub.Script.Evaluations.Enqueue(new Scripted(401, JNode.Parse("{\"error\":\"invalid_token\"}"),
                new List<(string, string)> { ("WWW-Authenticate", "DPoP error=\"invalid_token\"") }));
        }
        Pep pep = Pep.Create(Support.CentralConfig(stub, "async-central"));
        try
        {
            Decision permit = await pep.DecideAsync(Alice(), Read42());
            Assert.Equal(DecisionKind.Permit, permit.Kind);
            Assert.Equal("step-up", permit.Obligations[0].Kind);
            // The grant took its nonce retry on the awaited path too.
            List<Seen> grants = stub.Seen("/oauth2/token");
            Assert.Equal(2, grants.Count);
            Assert.Equal("n-token", grants[1].Proof()!.Get("nonce")!.Text);
            Assert.Equal(Decision.Deny("not the owner"), await pep.DecideAsync(Alice(), Read42()));
            Assert.Equal(DecisionKind.Unavailable, (await pep.DecideAsync(Alice(), Read42())).Kind);
            // A token the service refuses is replaced once, as on the blocking path.
            Assert.True((await pep.DecideAsync(Alice(), Read42())).IsPermit);
            Assert.Equal(3, stub.Seen("/oauth2/token").Count);
            Status status = pep.Status();
            Assert.Equal(4, status.Decisions);
            Assert.Equal(2, status.Allowed);
            Assert.Equal(1, status.Refused);
            Assert.Equal(1, status.Unavailable);
        }
        finally
        {
            await pep.StopAsync();
        }
        PepConfig gone = Support.CentralConfig(stub, "async-gone");
        gone.PdpUrl = "http://127.0.0.1:9/realm/r1";
        gone.TimeoutMs = 500;
        Pep missing = Pep.Create(gone);
        Assert.Equal(DecisionKind.Unavailable, (await missing.DecideAsync(Alice(), Read42())).Kind);
        Assert.Equal(1, missing.Status().Unavailable);
    }

    [Fact]
    public async Task The_client_timeout_is_unavailable_not_a_cancellation()
    {
        using Stub stub = new();
        lock (stub.Script.Gate)
        {
            stub.Script.EvaluationDelayMs = 3_000;
        }
        PepConfig configuration = Support.CentralConfig(stub, "async-timeout");
        configuration.TimeoutMs = 300;
        Pep pep = Pep.Create(configuration);
        Decision decision = await pep.DecideAsync(Alice(), Read42());
        Assert.Equal(DecisionKind.Unavailable, decision.Kind);
        Assert.Contains("could not be asked", decision.Why);
    }

    /// <summary>
    /// The evaluation is an awaited HTTP call, not the blocking one run on
    /// another thread: cancelling the caller's token abandons the request in
    /// flight. A Task.Run around Decide could not stop it, and would answer
    /// only when the stalled service did.
    /// </summary>
    [Fact]
    public async Task Cancelling_abandons_the_evaluation_in_flight()
    {
        using Stub stub = new();
        Pep pep = Pep.Create(Support.CentralConfig(stub, "async-cancel"));
        // A token first, so that the request the token cancels is the evaluation.
        Assert.True((await pep.DecideAsync(Alice(), Read42())).IsPermit);
        lock (stub.Script.Gate)
        {
            stub.Script.EvaluationDelayMs = 5_000;
        }
        using var cancel = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));
        var clock = Stopwatch.StartNew();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pep.DecideAsync(Alice(), Read42(), cancel.Token));
        Assert.True(clock.ElapsedMilliseconds < 3_000, "the cancellation took " + clock.ElapsedMilliseconds + " ms");
        // A cancelled caller is not counted as a decision.
        Assert.Equal(1, pep.Status().Decisions);
        using var already = new CancellationTokenSource();
        already.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pep.DecideAsync(Alice(), Read42(), already.Token));
    }

    [Fact]
    public async Task Local_start_decide_and_stop_async()
    {
        using Stub stub = Support.LocalStub();
        Pep pep = Pep.Create(Support.LocalConfig(stub, "async-local"));
        Assert.Equal(DecisionKind.Unavailable, (await pep.DecideAsync(Support.Alice(null), Support.On("read"))).Kind);
        await pep.StartAsync();
        try
        {
            Status started = pep.Status();
            Assert.True(started.Running);
            Assert.True(started.Registered);
            Assert.True(started.HoldsPolicy);
            Assert.True((await pep.DecideAsync(Support.Alice(null), Support.On("read"))).IsPermit);
            Assert.Equal(DecisionKind.Deny, (await pep.DecideAsync(Support.Alice(null), Support.On("write"))).Kind);
            Assert.Equal(0, stub.Count("/access/v1/evaluation"));
        }
        finally
        {
            await pep.StopAsync(CancellationToken.None);
        }
        Assert.False(pep.Status().Running);
        // StopAsync on a stopped PEP, and a second time, is harmless.
        await pep.StopAsync();
    }

    [Fact]
    public async Task A_cancelled_start_starts_nothing()
    {
        using Stub stub = Support.LocalStub();
        Pep pep = Pep.Create(Support.LocalConfig(stub, "async-start-cancelled"));
        using var cancel = new CancellationTokenSource();
        cancel.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pep.StartAsync(cancel.Token));
        Assert.False(pep.Status().Running);
        Assert.Equal(0, stub.Count("/xacml/pep/register"));
    }

    [Fact]
    public async Task A_throwing_async_decision_is_unavailable_and_noted()
    {
        string noted = "";
        Decision decision = await Pep.GuardedAsync(
            async () =>
            {
                await Task.Yield();
                throw new InvalidOperationException("engine bug");
            },
            why => noted = why);
        Assert.Equal(DecisionKind.Unavailable, decision.Kind);
        Assert.Contains("engine bug", noted);
        Assert.Equal(DecisionKind.Unavailable,
            (await Pep.GuardedAsync(() => throw new OperationCanceledException(), _ => { })).Kind);
    }

    static Subject Alice()
    {
        var subject = Subject.User("alice");
        subject.Properties.Set("acr", JNode.FromString("urn:example:mfa"));
        return subject;
    }

    static Access Read42() => Access.Of("read", "order", "42");
}
