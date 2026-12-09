using System;
using System.Data.SqlClient;
using System.Diagnostics;
using System.Net;
using System.Runtime.Serialization.Formatters.Binary;
using System.Security.Cryptography;

#pragma warning disable CS0618
namespace Shop
{
    public class Orders
    {
        public SqlDataReader Find(SqlConnection conn, string customer)
        {
            var cmd = new SqlCommand($"SELECT * FROM Orders WHERE Customer = '{customer}'", conn);
            Console.WriteLine("query for " + customer);
            return cmd.ExecuteReader();
        }

        public void Export(string path)
        {
            Process.Start("cmd.exe", "/c zip out.zip " + path);
            try { System.IO.File.Delete(path); } catch { }
        }

        public object Load(System.IO.Stream stream)
        {
            return new BinaryFormatter().Deserialize(stream);
        }

        public string Token()
        {
            var sessionToken = new Random().Next().ToString();
            var digest = MD5.Create().ComputeHash(System.Text.Encoding.UTF8.GetBytes(sessionToken));
            return Convert.ToBase64String(digest);
        }

        public void Sync()
        {
            ServicePointManager.ServerCertificateValidationCallback += (s, cert, chain, errors) => true;
            try
            {
                new WebClient().DownloadString("https://erp.example.com/orders");
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine(ex.Message);
            }
        }
    }
}
