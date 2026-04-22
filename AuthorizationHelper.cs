// AuthorizationHelper.cs
using System;
using System.Collections.Generic;

public static class AuthorizationHelper
{
    // Defines which roles are permitted for each protected route
    private static readonly Dictionary<string, List<string>> _routePermissions =
        new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase)
        {
            { "/admin/dashboard", new List<string> { "admin" } },
            { "/admin/users",     new List<string> { "admin" } },
            { "/reports",         new List<string> { "admin", "user" } },
            { "/profile",         new List<string> { "admin", "user" } }
        };

    // Returns true if the given session's role is allowed to access the route
    public static bool IsAuthorized(UserSession session, string route)
    {
        if (session == null)
            return false;

        if (!_routePermissions.TryGetValue(route, out List<string> allowedRoles))
            return false;

        return allowedRoles.Contains(session.Role, StringComparer.OrdinalIgnoreCase);
    }

    // Returns true if the session holds the specified role
    public static bool HasRole(UserSession session, string role)
    {
        if (session == null || string.IsNullOrWhiteSpace(role))
            return false;

        return string.Equals(session.Role, role, StringComparison.OrdinalIgnoreCase);
    }

    // Throws UnauthorizedAccessException if the session is not authorized for the route
    public static void EnforceAuthorization(UserSession session, string route)
    {
        if (!IsAuthorized(session, route))
            throw new UnauthorizedAccessException(
                $"Access denied: role '{session?.Role ?? "none"}' is not permitted to access '{route}'.");
    }
}
