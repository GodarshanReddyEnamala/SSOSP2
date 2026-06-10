using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Mvc;
using System.Security.Claims;

namespace SsoApi2.Controllers
{
    /// <summary>
    /// Handles Shibboleth SSO login and logout via OpenID Connect (OIDC) & JWT Bridge.
    ///
    /// Flow:
    ///   1. GET  /api/auth/Login      → Challenge OIDC middleware, redirect user to Shibboleth IdP
    ///   2. GET  /api/auth/Callback   → Retrieve OIDC JWT tokens (ID / Access token) and redirect user to SPA returnUrl with token
    ///   3. GET  /api/auth/Logout     → Sign out from local session and trigger OIDC SLO
    ///   4. GET  /api/auth/LoggedOut  → Receive OIDC SLO callback and redirect to home
    /// </summary>
    [AllowAnonymous]
    [Route("api/[controller]")]
    public class AuthController : Controller
    {
        private readonly IConfiguration _configuration;
        private readonly ILogger<AuthController> _logger;

        public AuthController(
            IConfiguration configuration,
            ILogger<AuthController> logger)
        {
            _configuration = configuration;
            _logger = logger;
        }

        // ─── Step 1: Initiate OIDC Login ───────────────────────────────────────
        [HttpGet("Login")]
        public IActionResult Login([FromQuery] string? returnUrl = null)
        {
            _logger.LogInformation("Initiating OIDC login flow. Target returnUrl: {ReturnUrl}", returnUrl);

            var redirectUrl = Url.Action("Callback", "Auth", new { returnUrl });
            var properties = new AuthenticationProperties 
            { 
                RedirectUri = redirectUrl 
            };

            // Challenge the OpenID Connect middleware to redirect the browser to the IdP
            return Challenge(properties, "OpenIdConnect");
        }

        // ─── Step 2: OIDC Post-Login Token Bridge Callback ─────────────────────
        [HttpGet("Callback")]
        public async Task<IActionResult> Callback([FromQuery] string? returnUrl = null)
        {
            var authResult = await HttpContext.AuthenticateAsync(CookieAuthenticationDefaults.AuthenticationScheme);
            var principal = authResult.Principal;
            Console.WriteLine("-------------authResult start-------------");
            Console.WriteLine(authResult);
            Console.WriteLine("-------------authResult end-------------");
            if (principal?.Identity?.IsAuthenticated != true)
            {
                _logger.LogWarning("OIDC Callback accessed but user is not authenticated.");
                return Unauthorized(new { error = "Not authenticated." });
            }

            // Retrieve the OIDC tokens saved in the session (requires options.SaveTokens = true in Program.cs)
            var idToken = authResult.Properties?.GetTokenValue("id_token");
            var accessToken = authResult.Properties?.GetTokenValue("access_token");
            var refreshToken = authResult.Properties?.GetTokenValue("refresh_token");

            var username = principal.FindFirst("preferred_username")?.Value 
                        ?? principal.FindFirst("sub")?.Value 
                        ?? principal.FindFirst(ClaimTypes.NameIdentifier)?.Value 
                        ?? "unknown";

            _logger.LogInformation("OIDC login validated successfully. User: {User}", username);

            var targetUrl = returnUrl ?? "/";

            // Safely append JWT token as a hash fragment so the SPA can extract it without leaking via server logs
            if (!string.IsNullOrEmpty(idToken))
            {
                var separator = targetUrl.Contains("#") ? "&" : "#";
                targetUrl = $"{targetUrl}{separator}token={Uri.EscapeDataString(idToken)}";
                
                if (!string.IsNullOrEmpty(accessToken))
                {
                    targetUrl = $"{targetUrl}&access_token={Uri.EscapeDataString(accessToken)}";
                }
            }
            else
            {
                _logger.LogWarning("OIDC login completed but no ID Token (JWT) was found in authentication properties.");
            }
            return Ok(new { idToken, accessToken, refreshToken });
            // return Redirect(targetUrl);
        }

        // ─── Step 3: Initiate OIDC Single Logout (SLO) ──────────────────────────
        [HttpGet("Logout")]
        public async Task<IActionResult> Logout([FromQuery] string? returnUrl = null, [FromServices] IHttpClientFactory httpClientFactory = null!)
        {
            _logger.LogInformation("Initiating OIDC Single Logout.");

            // Explicitly revoke the refresh token at the Identity Provider
            var authority = _configuration["Oidc:Authority"];
            var refreshToken = await HttpContext.GetTokenAsync(CookieAuthenticationDefaults.AuthenticationScheme, "refresh_token");
            var accessToken = await HttpContext.GetTokenAsync(CookieAuthenticationDefaults.AuthenticationScheme, "access_token");
            
            if (httpClientFactory != null)
            {
                var clientId = _configuration["Oidc:ClientId"];
                var clientSecret = _configuration["Oidc:ClientSecret"];
                var revokeEndpoint = authority!.Replace("/oidc/issuer", "/oauth2/revocation");
                var client = httpClientFactory.CreateClient("ShibbolethClient");

                async Task RevokeSpecificToken(string tokenStr, string typeHint)
                {
                    if (string.IsNullOrEmpty(tokenStr)) return;
                    var content = new FormUrlEncodedContent(new[]
                    {
                        new KeyValuePair<string, string>("token", tokenStr),
                        new KeyValuePair<string, string>("token_type_hint", typeHint),
                        new KeyValuePair<string, string>("client_id", clientId!),
                        new KeyValuePair<string, string>("client_secret", clientSecret!)
                    });
                    try 
                    {
                        var response = await client.PostAsync(revokeEndpoint, content);
                        if (!response.IsSuccessStatusCode)
                            _logger.LogWarning("Failed to revoke {TypeHint} at Shibboleth. Status code: {StatusCode}", typeHint, response.StatusCode);
                        else
                            _logger.LogInformation("Successfully revoked the {TypeHint} at Shibboleth.", typeHint);
                    }
                    catch (Exception ex)
                    {
                        _logger.LogWarning(ex, "Exception calling Shibboleth revocation endpoint for {TypeHint}.", typeHint);
                    }
                }

                await RevokeSpecificToken(refreshToken!, "refresh_token");
                await RevokeSpecificToken(accessToken!, "access_token");
            }

            // Read the id_token before signing out!
            var idToken = await HttpContext.GetTokenAsync(CookieAuthenticationDefaults.AuthenticationScheme, "id_token");

            // Clear the local ASP.NET Core session cookie
            await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);

            // Redirect to Shibboleth's OIDC end-session endpoint
            var returnUrlTarget = Url.Action("LoggedOut", "Auth", null, Request.Scheme);
            var endSessionEndpoint = authority!.Replace("/issuer", "/end-session");
            var shibbolethLogoutUrl = $"{endSessionEndpoint}?post_logout_redirect_uri={Uri.EscapeDataString(returnUrlTarget!)}&id_token_hint={idToken}";

            return Redirect(shibbolethLogoutUrl);
        }

        // ─── Step 4: Post-Logout Callback ──────────────────────────────────────
        [HttpGet("LoggedOut")]
        public IActionResult LoggedOut([FromQuery] string? returnUrl = null)
        {
            _logger.LogInformation("OIDC Single Sign-Out completed successfully.");
            // Immediately challenge the user again, which forces them to the Shibboleth login page.
            return RedirectToAction("Login", "Auth");
        }

        // ─── Step 5: Refresh Token Endpoint ──────────────────────────────────────
        [HttpPost("RefreshToken")]
        public async Task<IActionResult> RefreshToken([FromBody] RefreshTokenRequest request, [FromServices] IHttpClientFactory httpClientFactory, [FromServices] IConfiguration configuration)
        {
            if (string.IsNullOrEmpty(request.RefreshToken))
            {
                return BadRequest(new { error = "refresh_token is required" });
            }

            var authority = configuration["Oidc:Authority"];
            if (string.IsNullOrEmpty(authority)) return StatusCode(500, new { error = "OIDC Authority is missing" });

            var tokenEndpoint = authority.Replace("/issuer", "/token");
            var clientId = configuration["Oidc:ClientId"];
            var clientSecret = configuration["Oidc:ClientSecret"];

            var client = httpClientFactory.CreateClient("ShibbolethClient");
            var content = new FormUrlEncodedContent(new[]
            {
                new KeyValuePair<string, string>("grant_type", "refresh_token"),
                new KeyValuePair<string, string>("refresh_token", request.RefreshToken),
                new KeyValuePair<string, string>("client_id", clientId!),
                new KeyValuePair<string, string>("client_secret", clientSecret!)
            });

            var response = await client.PostAsync(tokenEndpoint, content);
            var responseContent = await response.Content.ReadAsStringAsync();

            if (!response.IsSuccessStatusCode)
            {
                _logger.LogError("Failed to refresh token: {Error}", responseContent);
                //return StatusCode((int)response.StatusCode, new { error = "Failed to refresh token", details = responseContent });
                return BadRequest(new
                {
                    success = false,
                    message = "Invalid Refresh Token",
                    statusCode = (int)response.StatusCode,
                    details = responseContent
                });
            }

            // Return the new tokens directly to the client
            return Content(responseContent, "application/json");
        }

        // ─── Step 6: Revoke Token Endpoint ───────────────────────────────────────
        [HttpPost("RevokeToken")]
        public async Task<IActionResult> RevokeToken([FromBody] RevokeTokenRequest request, [FromServices] IHttpClientFactory httpClientFactory, [FromServices] IConfiguration configuration)
        {
            if (string.IsNullOrEmpty(request.Token))
            {
                return BadRequest(new { error = "token is required" });
            }

            var authority = configuration["Oidc:Authority"];
            if (string.IsNullOrEmpty(authority)) return StatusCode(500, new { error = "OIDC Authority is missing" });

            var revokeEndpoint = authority.Replace("/oidc/issuer", "/oauth2/revocation");
            var clientId = configuration["Oidc:ClientId"];
            var clientSecret = configuration["Oidc:ClientSecret"];

            var client = httpClientFactory.CreateClient("ShibbolethClient");
            var content = new FormUrlEncodedContent(new[]
            {
                new KeyValuePair<string, string>("token", request.Token),
                new KeyValuePair<string, string>("token_type_hint", request.TokenTypeHint ?? "refresh_token"),
                new KeyValuePair<string, string>("client_id", clientId!),
                new KeyValuePair<string, string>("client_secret", clientSecret!)
            });

            var response = await client.PostAsync(revokeEndpoint, content);

            if (!response.IsSuccessStatusCode)
            {
                var responseContent = await response.Content.ReadAsStringAsync();
                _logger.LogError("Failed to revoke token: {Error}", responseContent);
                return StatusCode((int)response.StatusCode, new { error = "Failed to revoke token", details = responseContent });
            }

            return Ok(new { message = "Token successfully revoked" });
        }
    }

    public class RefreshTokenRequest
    {
        public string RefreshToken { get; set; } = string.Empty;
    }

    public class RevokeTokenRequest
    {
        public string Token { get; set; } = string.Empty;
        public string TokenTypeHint { get; set; } = "refresh_token"; // Optional, can be "access_token" or "refresh_token"
    }
}
