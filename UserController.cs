using Authapi.Data;
using Authapi.Models;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;

namespace Authapi.Controllers
{
    [Route("api/[controller]")]
    [ApiController]
    public class UserController : ControllerBase
    {
        private readonly AppDbContext _context;
        private readonly IConfiguration _config;

        public UserController(AppDbContext context, IConfiguration config)
        {
            _context = context;
            _config = config;
        }

        // ✅ User Signup
        [HttpPost("signup")]
        public async Task<IActionResult> Signup(User user)
        {
            if (user == null || string.IsNullOrWhiteSpace(user.Email) || string.IsNullOrWhiteSpace(user.Password))
                return BadRequest("Invalid user data");

            if (await _context.Users.AnyAsync(u => u.Email == user.Email))
                return BadRequest("Email already registered");

            _context.Users.Add(user);
            await _context.SaveChangesAsync();

            return Ok(new { message = "User registered successfully" });
        }

        // ✅ User Login + Token Generation
        [HttpPost("login")]
        public async Task<IActionResult> Login(User login)
        {
            if (login == null || string.IsNullOrWhiteSpace(login.Email) || string.IsNullOrWhiteSpace(login.Password))
                return BadRequest("Invalid login request");

            var user = await _context.Users.FirstOrDefaultAsync(u =>
                u.Email == login.Email && u.Password == login.Password);

            if (user == null)
                return Unauthorized("Invalid credentials");

            var token = GenerateJwtToken(user);

            return Ok(new
            {
                message = "Login successful",
                user = new
                {
                    user.Id,
                    user.Username,
                    user.Email
                },
                token
            });
        }

        // ✅ Token Generator
        private string GenerateJwtToken(User user)
        {
            var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_config["Jwt:Key"]));
            var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

            // Use ClaimTypes for consistency
            var claims = new[]
            {
                new Claim(ClaimTypes.NameIdentifier, user.Id.ToString()),
                new Claim(ClaimTypes.Name, user.Username),
                new Claim(ClaimTypes.Email, user.Email),
                  new Claim(ClaimTypes.Role, user.Role),
                new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString())
            };

            var token = new JwtSecurityToken(
                issuer: _config["Jwt:Issuer"],
                audience: _config["Jwt:Audience"],
                claims: claims,
                expires: DateTime.Now.AddHours(2),
                signingCredentials: creds);

            return new JwtSecurityTokenHandler().WriteToken(token);
        }

        // ✅ Protected Route — Requires valid token
        [Authorize]
        [HttpGet("profile")]
        public async Task<IActionResult> GetUserProfile()
        {
            var identity = HttpContext.User.Identity as ClaimsIdentity;

            if (identity != null && identity.Claims.Any())
            {
                var userClaims = identity.Claims;

                // Extract claims (consistent with ClaimTypes used in token)
                var userData = new
                {
                    Id = userClaims.FirstOrDefault(c => c.Type == ClaimTypes.NameIdentifier)?.Value,
                    Username = userClaims.FirstOrDefault(c => c.Type == ClaimTypes.Name)?.Value,
                    Email = userClaims.FirstOrDefault(c => c.Type == ClaimTypes.Email)?.Value
                };

                if (userData.Id == null)
                    return Unauthorized("User ID not found in token");

                if (!int.TryParse(userData.Id, out int userId))
                    return BadRequest("Invalid user ID format in token");

                // Fetch user from DB
                var profileData = await _context.Users.FindAsync(userId);
                if (profileData == null)
                    return NotFound(new { message = "User not found" });

                // Mask sensitive info
                profileData.Password = "********";

                return Ok(new
                {
                    message = "Profile fetched successfully",
                    data = profileData
                });
            }

            return Unauthorized("Invalid token or missing claims");
        }

        // ✅ Get User by ID (Public)
        [HttpGet("{id}")]
        public async Task<ActionResult<User>> GetUser(int id)
        {
            var user = await _context.Users.FindAsync(id);
            if (user == null)
                return NotFound(new { message = "User not found" });

            // Hide password for safety
            user.Password = "********";

            return user;
        }
    }
}
