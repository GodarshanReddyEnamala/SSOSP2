using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using System.Security.Claims;

namespace SsoApi2.Controllers
{
    // SessionController.cs
    [ApiController]
    [Authorize(AuthenticationSchemes = "Cookies,Bearer")] // Accepts both browser cookies and Postman API tokens
    [Route("api/[controller]")]
    public class SessionController : Controller
    {
        private readonly ILogger<SessionController> _logger;

        public SessionController(ILogger<SessionController> logger)
        {
            _logger = logger;
        }

        [HttpGet("Validate")]
        public IActionResult Validate()
        {
            var identity = User.Identity as ClaimsIdentity;

            if (identity == null || !identity.IsAuthenticated)
                return Unauthorized(new { valid = false, error = "Not logged in." });

            var username = User.FindFirst("urn:oid:0.9.2342.19200300.100.1.1")?.Value
                        ?? User.FindFirst(ClaimTypes.NameIdentifier)?.Value
                        ?? User.FindFirst("sub")?.Value
                        ?? User.FindFirst("preferred_username")?.Value
                        ?? User.FindFirst("username")?.Value
                        ?? User.FindFirst("name")?.Value
                        ?? User.FindFirst(ClaimTypes.Name)?.Value
                        ?? "unknown";

            var email = User.FindFirst("email")?.Value
                     ?? User.FindFirst(ClaimTypes.Email)?.Value;
            var loginTime = User.FindFirst("login_time")?.Value
                         ?? User.FindFirst("auth_time")?.Value;

            _logger.LogInformation("Session valid for: {User}", username);

            return Ok(new
            {
                valid = true,
                username,
                email,
                loginTime,
                claims = identity.Claims.Select(c => new { c.Type, c.Value })
            });
        }
    }
}
