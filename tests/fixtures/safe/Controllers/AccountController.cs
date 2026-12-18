using System;
using System.Data.SqlClient;
using System.IO;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Fixture.Controllers
{
    [Authorize]
    public class AccountController : Controller
    {
        private readonly AppDb _db;
        private readonly ILogger<AccountController> _log;
        private readonly string _apiKey = Environment.GetEnvironmentVariable("API_KEY");
        private const string PasswordPlaceholder = "your-password-here";

        public IActionResult Find(string name)
        {
            using var cmd = new SqlCommand("SELECT * FROM Users WHERE Name = @name", _conn);
            cmd.Parameters.AddWithValue("@name", name);
            return View(cmd.ExecuteReader());
        }

        public IActionResult Interp(int id)
        {
            return View(_db.Users.FromSqlInterpolated($"SELECT * FROM Users WHERE Id = {id}"));
        }

        public IActionResult Typed(int id)
        {
            var sql = "SELECT * FROM Users WHERE Id = " + id;
            return View(_db.Users.FromSqlRaw(sql));
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public IActionResult Save(string name) => Ok();

        public IActionResult Download(string file)
        {
            var safe = Path.GetFileName(file);
            return PhysicalFile(Path.Combine("/srv/files", safe), "application/octet-stream");
        }

        public IActionResult Go(string returnUrl)
        {
            if (Url.IsLocalUrl(returnUrl))
                return Redirect(returnUrl);
            return RedirectToAction("Index");
        }

        public IActionResult Home(string tab)
        {
            return Redirect(Url.Content("~/") + "#tab=" + Uri.EscapeDataString(tab));
        }

        public IActionResult Boom()
        {
            try { return Ok(); }
            catch (Exception ex) { _log.LogError(ex, "failed"); return Problem("Something went wrong."); }
        }

        public void Cancel()
        {
            try { DoWork(); }
            catch (OperationCanceledException) { }
        }
    }
}
