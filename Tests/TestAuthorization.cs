// Tests/TestAuthorization.cs
using NUnit.Framework;
using System;

[TestFixture]
public class TestAuthorization
{
    private UserSession _adminSession;
    private UserSession _userSession;

    [SetUp]
    public void SetUp()
    {
        _adminSession = new UserSession
        {
            UserID   = 1,
            Username = "adminuser",
            Email    = "admin@safevault.com",
            Role     = "admin"
        };

        _userSession = new UserSession
        {
            UserID   = 2,
            Username = "regularuser",
            Email    = "user@safevault.com",
            Role     = "user"
        };
    }

    // ── Role Check Tests ───────────────────────────────────────────────────────

    [Test]
    public void TestAdminHasAdminRole()
    {
        Assert.IsTrue(AuthorizationHelper.HasRole(_adminSession, "admin"),
            "Admin session should have the admin role.");
    }

    [Test]
    public void TestRegularUserDoesNotHaveAdminRole()
    {
        Assert.IsFalse(AuthorizationHelper.HasRole(_userSession, "admin"),
            "Regular user should not have the admin role.");
    }

    [Test]
    public void TestNullSessionHasNoRole()
    {
        Assert.IsFalse(AuthorizationHelper.HasRole(null, "admin"),
            "Null session should not pass role check.");
    }

    // ── Route Authorization Tests ──────────────────────────────────────────────

    [Test]
    public void TestAdminCanAccessAdminDashboard()
    {
        Assert.IsTrue(AuthorizationHelper.IsAuthorized(_adminSession, "/admin/dashboard"),
            "Admin should be authorized to access the admin dashboard.");
    }

    [Test]
    public void TestRegularUserCannotAccessAdminDashboard()
    {
        Assert.IsFalse(AuthorizationHelper.IsAuthorized(_userSession, "/admin/dashboard"),
            "Regular user must be denied access to the admin dashboard.");
    }

    [Test]
    public void TestRegularUserCanAccessProfile()
    {
        Assert.IsTrue(AuthorizationHelper.IsAuthorized(_userSession, "/profile"),
            "Regular user should be authorized to access their profile.");
    }

    [Test]
    public void TestUnauthenticatedUserCannotAccessProtectedRoute()
    {
        Assert.IsFalse(AuthorizationHelper.IsAuthorized(null, "/profile"),
            "Unauthenticated (null) session should be denied access to protected routes.");
    }

    [Test]
    public void TestUnknownRouteIsDenied()
    {
        Assert.IsFalse(AuthorizationHelper.IsAuthorized(_adminSession, "/unknown/route"),
            "Any route not in the permissions map should be denied.");
    }

    // ── Enforcement Tests ──────────────────────────────────────────────────────

    [Test]
    public void TestEnforceAuthorizationThrowsForUnauthorizedUser()
    {
        Assert.Throws<UnauthorizedAccessException>(
            () => AuthorizationHelper.EnforceAuthorization(_userSession, "/admin/dashboard"),
            "EnforceAuthorization should throw for a regular user trying to access admin routes.");
    }

    [Test]
    public void TestEnforceAuthorizationDoesNotThrowForAdmin()
    {
        Assert.DoesNotThrow(
            () => AuthorizationHelper.EnforceAuthorization(_adminSession, "/admin/dashboard"),
            "EnforceAuthorization should not throw for an admin accessing admin routes.");
    }
}
