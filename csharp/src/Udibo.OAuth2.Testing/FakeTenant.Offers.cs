using System.Net;
using System.Text;
using System.Text.Json.Nodes;

namespace Udibo.OAuth2.Testing;

public sealed partial class FakeTenant
{
    private sealed record Seat(string Id, string User, string Role, DateTimeOffset When);
    private static JsonObject Member(Org org, Person user, string role, Offer? offer = null)
    {
        var seat = org.Seats.GetValueOrDefault((user.Id, role));
        return new()
        {
            ["id"] = offer?.Id ?? seat!.Id,
            ["userId"] = user.Id,
            ["role"] = role,
            ["organizationId"] = org.Id,
            ["returnTo"] = offer?.ReturnTo,
            ["name"] = user.Username ?? user.Email ?? user.Id,
            ["email"] = user.Email,
            ["acceptedAt"] = seat == null ? null : Iso(seat.When)
        };
    }
    private static JsonObject Invitation(Offer offer, string? user = null, DateTimeOffset? when = null) => new()
    {
        ["id"] = offer.Id,
        ["organizationId"] = offer.Org,
        ["email"] = offer.Email,
        ["role"] = offer.Role,
        ["createdAt"] = Iso(offer.Created),
        ["updatedAt"] = Iso(when ?? offer.Created),
        ["deletedAt"] = null,
        ["returnTo"] = offer.ReturnTo,
        ["acceptedAt"] = when.HasValue ? Iso(when.Value) : null,
        ["acceptedByUserId"] = user,
        ["expiresAt"] = Iso(offer.Created.AddDays(7)),
        ["invitedByUserId"] = offer.Inviter
    };

    private static bool AllowedReturn(string? value)
    {
        if (value is not { Length: > 0 and <= 2048 } || value.Any(char.IsControl) || value.Contains('\\', StringComparison.Ordinal)) return false;
        if (value[0] == '/') return !value.StartsWith("//", StringComparison.Ordinal);
        return Uri.TryCreate(value, UriKind.Absolute, out var url) && url.UserInfo.Length == 0 &&
            (url.GetLeftPart(UriPartial.Authority) == Redirect.GetLeftPart(UriPartial.Authority));
    }

    private HttpResponseMessage Invite(Org org, Person caller, bool owner, JsonObject? body)
    {
        var email = Text(body?["email"]);
        var tier = Text(body?["role"]);
        if (email == null || email.Split('@') is not [{ Length: > 0 }, var domain] || domain.Split('.') is not [{ Length: > 0 }, .., { Length: > 0 }] || email.Any(char.IsWhiteSpace)) return FieldError("email", "Enter a valid email address");
        if (tier == null || !BuiltIn.Contains(tier, StringComparer.Ordinal) && !roles.Values.Any(r => r.Slug == tier)) return FieldError("role", "Unknown role");
        if (tier == "owner" && !owner) return Problem(403, "Only owners may grant ownership.");
        if (body!.ContainsKey("return_to") && !AllowedReturn(Text(body["return_to"]))) return FieldError("return_to", "Expected a registered return origin.");
        var person = people.Values.FirstOrDefault(p => email.Equals(p.Email, StringComparison.OrdinalIgnoreCase));
        if ((person != null && Has(org, person.Id, tier)) || offers.Values.Any(o => o.Org == org.Id && o.Role == tier && o.Email.Equals(email, StringComparison.OrdinalIgnoreCase))) return Problem(409, "Role already held or offered.");
        var offer = new Offer(Id(), org.Id, person?.Id, Lower(email), tier, caller.Id, clock.GetUtcNow(), Text(body["return_to"]));
        offers.Add(offer.Id, offer);
        return person == null ? Json(new() { ["status"] = "invitation", ["invitation"] = Invitation(offer) }, 201) : Json(new() { ["status"] = "membership", ["membership"] = Member(org, person, tier, offer) }, 201);
    }
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Globalization", "CA1308", Justification = "Tenant invitation addresses use lowercase on the wire.")]
    private static string Lower(string email) => email.ToLowerInvariant();

    private HttpResponseMessage ListOffers(Person caller)
    {
        var rows = new JsonArray();
        string? unverified = caller.EmailVerified ? null : caller.Email;
        foreach (var offer in offers.Values)
        {
            if (offer.User == null)
            {
                if (!offer.Email.Equals(caller.Email, StringComparison.OrdinalIgnoreCase) || offer.Created.AddDays(7) <= clock.GetUtcNow()) continue;
                if (!caller.EmailVerified) { unverified = caller.Email; continue; }
            }
            else if (offer.User != caller.Id) continue;
            rows.Add((JsonNode)new JsonObject { ["id"] = offer.Id, ["organizationName"] = organizations[offer.Org].Name, ["roleName"] = RoleName(offer.Role) });
        }
        return Json(new() { ["offers"] = rows, ["unverifiedEmail"] = unverified });
    }

    private HttpResponseMessage Accept(Person user, string id)
    {
        if (!offers.TryGetValue(id, out var offer) || offer.User != null && offer.User != user.Id) return Json(new() { ["status"] = "invalid" });
        if (offer.User == null)
        {
            if (!user.EmailVerified || !offer.Email.Equals(user.Email, StringComparison.OrdinalIgnoreCase)) return Json(new() { ["status"] = "wrong-account" });
            if (offer.Created.AddDays(7) <= clock.GetUtcNow()) return Json(new() { ["status"] = "expired" });
        }
        var org = organizations[offer.Org];
        if (offer.User == null) accepted.Add((offer, user.Id, clock.GetUtcNow()));
        offers.Remove(id);
        org.Members.TryAdd(user.Id, new(StringComparer.Ordinal));
        if (!Has(org, user.Id, offer.Role)) org.Roles[user.Id] = [.. org.Roles.GetValueOrDefault(user.Id, []), offer.Role];
        org.Seats.TryAdd((user.Id, offer.Role), new(id, user.Id, offer.Role, clock.GetUtcNow()));
        return Json(new() { ["status"] = "accepted", ["membership"] = Member(org, user, offer.Role, offer) });
    }

    private HttpResponseMessage Vocabulary(Uri url)
    {
        var keys = ProtocolText.DecodeForm(Encoding.UTF8.GetBytes(url.Query.TrimStart('?'))).Where(p => p.Key == "permission").Select(p => p.Value).ToArray();
        if (keys.Length > 500) return FieldError("permission", "Name at most 500 permission keys, as many as a tenant may register");
        if (keys.Contains("", StringComparer.Ordinal)) return FieldError("permission", "Name a permission key in every permission parameter");
        var rows = new JsonArray();
        foreach (var tier in BuiltIn) rows.Add((JsonNode)new JsonObject { ["slug"] = tier, ["name"] = RoleName(tier) });
        foreach (var role in roles.Values)
            if (keys.Length == 0 || role.Permissions.Any(key => !removed.Contains(key) && keys.Contains(key, StringComparer.Ordinal)))
                rows.Add((JsonNode)new JsonObject { ["id"] = role.Id, ["slug"] = role.Slug, ["name"] = role.Name });
        return ArrayResponse(rows);
    }

    private HttpResponseMessage MemberRoles(Org org, string user, HttpMethod method, string[] path, JsonObject? body)
    {
        if (!org.Members.ContainsKey(user)) return Problem(404, "Organization member not found");
        if (path.Length == 4 && method == HttpMethod.Get)
        {
            var rows = new JsonArray();
            foreach (var r in roles.Values.Where(role => org.Assignments.ContainsKey((user, role.Id))))
                rows.Add((JsonNode)new JsonObject { ["id"] = r.Id, ["builtInRole"] = null, ["organizationId"] = null, ["slug"] = r.Slug, ["name"] = r.Name, ["permissions"] = Strings(r.Permissions.Where(k => !removed.Contains(k))) });
            return ArrayResponse(rows);
        }
        if (path.Length == 4 && method == HttpMethod.Post)
        {
            if (Text(body?["roleId"]) is not { Length: > 0 } role) return FieldError("roleId", "Expected a role identifier.");
            if (!roles.ContainsKey(role)) return Problem(404, "Organization role not found");
            var created = org.Assignments.TryAdd((user, role), Id());
            return Json(new() { ["id"] = org.Assignments[(user, role)], ["subjectId"] = user, ["subjectRole"] = null, ["roleId"] = role, ["builtInRole"] = null, ["scopeType"] = "organization", ["scopeId"] = org.Id, ["created"] = created }, 201);
        }
        if (path.Length == 5 && method == HttpMethod.Delete)
        {
            if (path[4] is "owner" or "admin" or "member" or "support") return Problem(403, "Use membership management for built-in roles.");
            if (org.Assignments.Remove((user, path[4]))) return new(HttpStatusCode.NoContent);
        }
        return Missing();
    }
}
