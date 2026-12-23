using System.Net;
using System.Text;
using System.Text.Json.Nodes;

namespace Udibo.OAuth2.Testing;

public sealed partial class FakeTenant
{
    private sealed record Role(string Id, string Slug, string Name, string[] Permissions);
    private sealed record Offer(string Id, string Org, string? User, string Email, string Role, string Inviter, DateTimeOffset Created, string? ReturnTo);
    private readonly List<(Offer Offer, string User, DateTimeOffset When)> accepted = [];
    private readonly Dictionary<string, Offer> offers = new(StringComparer.Ordinal);
    private readonly Dictionary<string, Role> roles = new(StringComparer.Ordinal);
    private static readonly string[] BuiltIn = ["owner", "admin", "member"];

    /// <summary>Define a role that a manager can assign within one organization. Return the role identifier.</summary>
    public string AddRole(IEnumerable<string> permissions, string? slug = null, string? name = null)
    {
        ArgumentNullException.ThrowIfNull(permissions);
        var id = Id();
        slug ??= "role-" + id;
        if (!ValidSlug(slug) || BuiltIn.Contains(slug, StringComparer.Ordinal) || roles.Values.Any(r => r.Slug == slug)) throw new ArgumentException("Expected a unique role slug.", nameof(slug));
        var keys = permissions.ToArray();
        if (keys.Any(removed.Contains)) throw new ArgumentException("Permission is not registered.", nameof(permissions));
        roles.Add(id, new(id, slug, name ?? slug, keys));
        roleIds[slug] = id;
        return id;
    }

    private static bool ValidSlug(string? slug) => slug is { Length: > 0 and <= 100 } && slug.Split('-').All(s => s.Length > 0 && s.All(c => char.IsAsciiLetterLower(c) || char.IsAsciiDigit(c)));
    private static bool ValidName(string? name) => name is { Length: > 0 and <= 100 } && !name.Any(char.IsControl);
    private static HttpResponseMessage ArrayResponse(JsonArray array) => new() { Content = new StringContent(array.ToJsonString(), Encoding.UTF8, "application/json") };
    private static HttpResponseMessage Page(Uri uri, IEnumerable<JsonObject> items)
    {
        var query = uri.Query.TrimStart('?');
        var limit = double.TryParse(First(query, "limit"), System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var number) && double.IsFinite(number) ? (int)Math.Clamp(number, 1, 100) : 20;
        var ordered = items.OrderBy(row => Text(row["id"]), StringComparer.Ordinal).ToArray();
        JsonObject? cursor = null;
        if (First(query, "cursor") is { Length: > 0 } encoded)
        {
            try { cursor = System.Text.Json.Nodes.JsonNode.Parse(Convert.FromBase64String(encoded)) as JsonObject; }
            catch (FormatException) { }
            catch (System.Text.Json.JsonException) { }
        }
        var before = Text(cursor?["direction"]) == "prev";
        var anchor = Text(cursor?["id"]);
        var rows = anchor == null ? ordered : ordered.Where(row => before ? string.CompareOrdinal(Text(row["id"]), anchor) < 0 : string.CompareOrdinal(Text(row["id"]), anchor) > 0).ToArray();
        var slice = (before ? rows.TakeLast(limit) : rows.Take(limit)).ToArray();
        static string Cursor(JsonObject row, string direction) => Convert.ToBase64String(Encoding.UTF8.GetBytes(new JsonObject { ["id"] = Text(row["id"]), ["direction"] = direction }.ToJsonString()));
        var links = new JsonObject { ["next"] = slice.Length == 0 ? null : Cursor(slice[^1], "next"), ["prev"] = slice.Length == 0 || slice[0] == ordered[0] ? null : Cursor(slice[0], "prev") };
        return Json(new() { ["data"] = new JsonArray(slice.Cast<JsonNode>().ToArray()), ["cursors"] = links, ["hasMore"] = rows.Length > limit });
    }
    private static JsonObject OrganizationJson(Org org) => new() { ["id"] = org.Id, ["name"] = org.Name, ["slug"] = org.Slug, ["metadata"] = org.Metadata.DeepClone(), ["createdAt"] = Iso(org.Created), ["updatedAt"] = Iso(org.Updated), ["deletedAt"] = null };
    private static HttpResponseMessage Missing() => Problem(404, "Organization not found");
    private static bool Has(Org org, string id, string role) => org.Roles.TryGetValue(id, out var held) && held.Contains(role, StringComparer.Ordinal);

    private void EndMembership(Org org, string id)
    {
        org.Members.Remove(id);
        org.Roles.Remove(id);
        foreach (var key in org.Seats.Keys.Where(k => k.User == id).ToArray()) org.Seats.Remove(key);
        foreach (var key in org.Assignments.Keys.Where(k => k.User == id).ToArray()) org.Assignments.Remove(key);
        foreach (var offer in offers.Values.Where(o => o.Org == org.Id && (o.User == id || o.Email.Equals(people[id].Email, StringComparison.OrdinalIgnoreCase))).ToArray()) offers.Remove(offer.Id);
    }

    private HttpResponseMessage Organizations(Person caller, HttpRequestMessage request, JsonObject? body)
    {
        var path = request.RequestUri!.AbsolutePath.Split('/')[3..];
        var method = request.Method;
        var user = caller.Id;
        var name = Text(body?["name"]);
        if (path.Length == 0)
        {
            if (method == HttpMethod.Get) return Page(request.RequestUri, organizations.Values.Where(o => o.Members.ContainsKey(user)).Select(OrganizationJson));
            if (method != HttpMethod.Post) return Missing();
            var slug = Text(body?["slug"]);
            if (!ValidName(name)) return FieldError("name", "Invalid organization name");
            if (!ValidSlug(slug)) return FieldError("slug", "Invalid organization slug");
            if (organizations.Values.Any(o => o.Slug == slug)) return Problem(409, "Slug in use.");
            if (body!.ContainsKey("metadata") && (body["metadata"] is not JsonObject metadata || !ValidMetadata(metadata))) return FieldError("metadata", "Invalid metadata.");
            var created = AddOrganization(slug, name);
            if (body["metadata"] is JsonObject fields) organizations[created] = organizations[created] with { Metadata = fields.DeepClone().AsObject() };
            AddMember(created, user, [], ["owner"]);
            return Json(OrganizationJson(organizations[created]), 201);
        }
        if (path is ["offers"] && method == HttpMethod.Get) return ListOffers(caller);
        if (path is ["offers", var offered, "accept"] && method == HttpMethod.Post) return Accept(caller, offered);
        if (Current(user, path[0]) is not { } org) return Missing();
        if (path.Length == 1 && method == HttpMethod.Get) return Json(OrganizationJson(org));
        if (path is [_, "members"] && method == HttpMethod.Get)
            return Page(request.RequestUri, org.Seats.Values.Select(s => Member(org, people[s.User], s.Role)));
        bool owner = Has(org, user, "owner");
        if (!owner && !Has(org, user, "admin")) return Missing();
        if (path.Length == 1 && method == HttpMethod.Patch)
        {
            if (body == null) return Problem(400, "Invalid organization");
            var slug = Text(body["slug"]);
            if (body.ContainsKey("name") && !ValidName(name)) return FieldError("name", "Invalid organization name");
            if (body.ContainsKey("slug") && !ValidSlug(slug)) return FieldError("slug", "Invalid slug");
            if (organizations.Values.Any(o => o.Id != org.Id && o.Slug == slug)) return Problem(409, "Slug in use.");
            if (body.ContainsKey("metadata") && (body["metadata"] is not JsonObject metadata || !ValidMetadata(metadata))) return FieldError("metadata", "Invalid metadata.");
            organizations[org.Id] = org with { Name = name ?? org.Name, Slug = slug ?? org.Slug, Updated = clock.GetUtcNow(), Metadata = body["metadata"]?.DeepClone().AsObject() ?? org.Metadata };
            return Json(OrganizationJson(organizations[org.Id]));
        }
        if (path.Length == 1 && method == HttpMethod.Delete)
        {
            if (!owner) return Problem(403, "Only owners can delete an organization.");
            if (grants.Exists(g => g.Organization && g.Subject == org.Id)) return Problem(409, "Organization still holds resource grants.");
            organizations.Remove(org.Id);
            foreach (var pending in offers.Values.Where(o => o.Org == org.Id).ToArray()) offers.Remove(pending.Id);
            return new(HttpStatusCode.NoContent);
        }
        if (path is [_, "member-roles"] && method == HttpMethod.Get) return Vocabulary(request.RequestUri);
        if (path is [_, "invitations"])
        {
            if (method == HttpMethod.Post) return Invite(org, caller, owner, body);
            if (method == HttpMethod.Get)
            {
                var status = First(request.RequestUri.Query.TrimStart('?'), "status") ?? "";
                if (status is not ("" or "outstanding" or "unaccepted")) return FieldError("status", "status must be outstanding or unaccepted");
                var rows = offers.Values.Where(o => o.Org == org.Id && o.User == null && (status != "outstanding" || o.Created.AddDays(7) > clock.GetUtcNow())).Select(o => Invitation(o));
                if (status.Length == 0) rows = rows.Concat(accepted.Where(a => a.Offer.Org == org.Id).Select(a => Invitation(a.Offer, a.User, a.When)));
                return Page(request.RequestUri, rows);
            }
        }
        if (path is [_, "invitations", var invite] && method == HttpMethod.Delete && offers.TryGetValue(invite, out var found) && found.Org == org.Id && found.User == null)
        {
            offers.Remove(invite);
            return new(HttpStatusCode.NoContent);
        }
        if (path is [_, "members", var subject, "roles", ..]) return MemberRoles(org, subject, method, path, body);
        if (path is [_, "members", var target, var tier] && method == HttpMethod.Delete)
        {
            if (tier == "owner" && !owner) return Problem(403, "Only owners can revoke ownership.");
            var pending = offers.Values.FirstOrDefault(o => o.Org == org.Id && o.User == target && o.Role == tier);
            if (pending != null) { offers.Remove(pending.Id); return new(HttpStatusCode.NoContent); }
            if (!Has(org, target, tier)) return Missing();
            if (tier == "owner" && org.Members.Keys.Count(id => Has(org, id, "owner")) == 1) return Problem(409, "An organization requires an owner.");
            org.Seats.Remove((target, tier));
            org.Roles[target] = [.. org.Roles[target].Where(t => t != tier)];
            if (org.Roles[target].Length == 0) EndMembership(org, target);
            return new(HttpStatusCode.NoContent);
        }
        return Missing();
    }
}
