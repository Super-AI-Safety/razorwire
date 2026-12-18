using System;
using System.Data.SqlClient;
using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Runtime.Serialization.Formatters.Binary;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Fixture.Controllers
{
    public class AccountController : Controller
    {
        private readonly AppDb _db;
        private const string AwsKeyId = "AKIAZ7QW4RT2LXFIXTUR";   // expect: RW703 (fake key used as a test fixture)

        [HttpGet]
        public IActionResult Find(string name)
        {
            var sql = "SELECT * FROM Users WHERE Name = '" + name + "'";
            using var cmd = new SqlCommand(sql, _conn);   // expect: RW101
            return View(cmd.ExecuteReader());
        }

        [HttpGet]
        public IActionResult Raw(string id)
        {
            var users = _db.Users.FromSqlRaw($"SELECT * FROM Users WHERE Id = {id}");   // expect: RW101
            return View(users);
        }

        [HttpPost]
        public IActionResult Ping(string host)   // expect: RW510
        {
            Process.Start("cmd.exe", "/c ping " + host);   // expect: RW103
            return Ok();
        }

        [HttpPost]
        public IActionResult DeleteUser(int id) => Ok();   // expect: RW510, RW512

        public IActionResult Download(string file)
        {
            return PhysicalFile(Path.Combine("/srv/files", file), "application/octet-stream");   // expect: RW120
        }

        public IActionResult Go(string returnUrl)
        {
            return Redirect(returnUrl);   // expect: RW131
        }

        public async System.Threading.Tasks.Task<IActionResult> Fetch(string url)
        {
            var body = await new HttpClient().GetStringAsync(url);   // expect: RW130
            return Content(body);
        }

        public IActionResult Load(Stream s)
        {
            var obj = new BinaryFormatter().Deserialize(s);   // expect: RW301
            return Ok(obj);
        }

        public string Hash(string password)
        {
            using var md5 = MD5.Create();   // expect: RW401
            return Convert.ToBase64String(md5.ComputeHash(System.Text.Encoding.UTF8.GetBytes(password)));
        }

        public IActionResult Boom()
        {
            try { return Ok(); }
            catch (Exception ex) { return Content(ex.ToString()); }   // expect: RW802
        }
    }
}
