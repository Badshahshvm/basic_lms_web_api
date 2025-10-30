using Authapi.Data;
using Authapi.Models;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using System;
using System.Linq;
using System.Security.Claims;
using System.Threading.Tasks;

namespace Authapi.Controllers
{
    [Route("api/[controller]")]
    [ApiController]
    public class PaymentController : ControllerBase
    {
        private readonly AppDbContext _context;

        public PaymentController(AppDbContext context)
        {
            _context = context;
        }

        // 🔹 Simulated payment API (not real payment gateway)
        [Authorize]
        [HttpPost("pay")]
        public async Task<IActionResult> MakePayment([FromBody] Payment paymentRequest)
        {
            if (paymentRequest == null)
                return BadRequest("Invalid payment data.");

            var identity = HttpContext.User.Identity as ClaimsIdentity;
            if (identity == null || !identity.Claims.Any())
                return Unauthorized("Invalid or missing token.");

            var userIdClaim = identity.Claims.FirstOrDefault(c => c.Type == ClaimTypes.NameIdentifier)?.Value;
            if (userIdClaim == null)
                return Unauthorized("User ID missing in token.");

            if (paymentRequest.CourseId == Guid.Empty || paymentRequest.Amount <= 0)
                return BadRequest("Invalid course ID or amount.");

            paymentRequest.Id = Guid.NewGuid();
            paymentRequest.UserId = int.Parse(userIdClaim);
            paymentRequest.Status = "Success"; // Simulated payment success
            paymentRequest.CreatedAt = DateTime.UtcNow;

            _context.Payments.Add(paymentRequest);
            await _context.SaveChangesAsync();

            return Ok(new
            {
                message = "Payment successful",
                payment = paymentRequest
            });
        }

        // 🔹 Get logged-in user's payment history
        [Authorize]
        [HttpGet("history")]
        public async Task<IActionResult> GetPaymentHistory()
        {
            var identity = HttpContext.User.Identity as ClaimsIdentity;
            if (identity == null || !identity.Claims.Any())
                return Unauthorized("Invalid or missing token.");

            var userIdClaim = identity.Claims.FirstOrDefault(c => c.Type == ClaimTypes.NameIdentifier)?.Value;
            if (userIdClaim == null)
                return Unauthorized("User ID missing in token.");

            int userId = int.Parse(userIdClaim);

            var payments = await _context.Payments
                .Where(p => p.UserId == userId)
                .OrderByDescending(p => p.CreatedAt)
                .ToListAsync();

            return Ok(new
            {
                message = "Payment history fetched successfully",
                data = payments
            });
        }
    }
}
