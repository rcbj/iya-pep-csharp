// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

namespace IyaSec.IyaPep;

/// <summary>The AuthZEN evaluation body both modes decide, and the objects read back.</summary>
public static class Bodies
{
    public static string RootOf(string? propertyPath)
    {
        if (string.IsNullOrEmpty(propertyPath))
        {
            return "";
        }
        int dot = propertyPath.IndexOf('.');
        return dot < 0 ? propertyPath : propertyPath[..dot];
    }

    public static JNode EvaluationBody(Subject subject, Access access, string? application, List<string>? supported)
    {
        JNode subjectJson = JNode.Object();
        subjectJson.Set("type", JNode.FromString(subject.Kind));
        subjectJson.Set("id", JNode.FromString(subject.Id));
        if (subject.Properties.IsObject && subject.Properties.Props.Count > 0)
        {
            subjectJson.Set("properties", ObjectOf(subject.Properties));
        }
        JNode action = JNode.Object();
        action.Set("name", JNode.FromString(access.Action));
        if (access.ActionProperties.IsObject && access.ActionProperties.Props.Count > 0)
        {
            action.Set("properties", ObjectOf(access.ActionProperties));
        }
        JNode resource = JNode.Object();
        resource.Set("type", JNode.FromString(access.ResourceType));
        resource.Set("id", JNode.FromString(access.ResourceId));
        if (access.ResourceProperties.IsObject && access.ResourceProperties.Props.Count > 0)
        {
            resource.Set("properties", ObjectOf(access.ResourceProperties));
        }
        JNode context = JNode.Object();
        if (access.Context.IsObject)
        {
            foreach (string key in access.Context.Keys)
            {
                context.Set(key, access.Context.Get(key)!.Copy());
            }
        }
        context.Set("application", JNode.FromString(application ?? ""));
        context.Remove("supported_obligations");
        if (supported is { Count: > 0 })
        {
            JNode list = JNode.Array();
            foreach (string item in supported)
            {
                list.Items.Add(JNode.FromString(item));
            }
            context.Set("supported_obligations", list);
        }
        JNode body = JNode.Object();
        body.Set("subject", subjectJson);
        body.Set("action", action);
        body.Set("resource", resource);
        body.Set("context", context);
        return body;
    }

    public static Obligation? ObligationFrom(JNode? value)
    {
        if (value is not { IsObject: true } || value.Get("id") is not { IsText: true } id)
        {
            return null;
        }
        JNode? kind = value.Get("type");
        JNode? properties = value.Get("properties");
        JNode copied = properties is { IsObject: true } ? properties.Copy() : JNode.Object();
        return new Obligation(id.Text, kind is { IsText: true } ? kind.Text : "custom", copied);
    }

    public static Obligation? AdviceFrom(JNode? value)
    {
        if (value is not { IsObject: true } || value.Get("id") is not { IsText: true } id)
        {
            return null;
        }
        JNode properties = JNode.Object();
        JNode? attributes = value.Get("attributes");
        if (attributes is { IsArray: true })
        {
            foreach (JNode attribute in attributes.Items)
            {
                if (attribute is not { IsObject: true } || attribute.Get("id") is not { IsText: true } name)
                {
                    continue;
                }
                JNode? raw = attribute.Get("value");
                if (raw is null || raw.IsNull)
                {
                    continue;
                }
                string text = raw.IsText ? raw.Text : raw.Dump();
                JNode? existing = properties.Get(name.Text);
                if (existing is null)
                {
                    properties.Set(name.Text, JNode.FromString(text));
                }
                else if (existing.IsArray)
                {
                    existing.Items.Add(JNode.FromString(text));
                }
                else
                {
                    JNode list = JNode.Array();
                    list.Items.Add(existing);
                    list.Items.Add(JNode.FromString(text));
                    properties.Set(name.Text, list);
                }
            }
        }
        return new Obligation(id.Text, id.Text, properties);
    }

    public static Fresh? PullSubjectRoots(Credential credential, string baseUrl, string? token)
    {
        string url = baseUrl + "/xacml/pep/authzen-catalogue";
        var extra = new List<Field>();
        if (!string.IsNullOrEmpty(token))
        {
            extra.Add(new Field("If-None-Match", "\"" + token + "\""));
        }
        Answer answer = credential.Call(Audience.Pep, "GET", url, "application/json", extra, null);
        if (answer.Status == 304 && !string.IsNullOrEmpty(token))
        {
            return null;
        }
        if (answer.Status != 200)
        {
            throw new PepException("refused", "the catalogue pull answered " + answer.Status);
        }
        JNode? json = answer.Json();
        if (json is not { IsObject: true })
        {
            throw new PepException("policy", "the catalogue pull is not JSON");
        }
        JNode? rows = json.Get("rows");
        if (rows is not { IsArray: true })
        {
            throw new PepException("policy", "the catalogue pull has no rows array");
        }
        var roots = new HashSet<string>(StringComparer.Ordinal);
        foreach (JNode row in rows.Items)
        {
            if (row is { IsObject: true } && row.Get("object") is { IsText: true, Text: "subject" } && row.Get("property") is { IsText: true } property)
            {
                roots.Add(RootOf(property.Text));
            }
        }
        JNode? sync = json.Get("syncToken");
        string freshToken = sync is { IsText: true } ? sync.Text : "";
        return new Fresh(freshToken, roots);
    }

    static JNode ObjectOf(JNode mapping)
    {
        JNode copy = JNode.Object();
        foreach (string key in mapping.Keys)
        {
            copy.Set(key, mapping.Get(key)!.Copy());
        }
        return copy;
    }
}

public sealed class Fresh
{
    public string Token { get; }
    public HashSet<string> Roots { get; }

    public Fresh(string token, HashSet<string> roots)
    {
        Token = token;
        Roots = roots;
    }
}
