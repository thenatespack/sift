package demo

import android.database.sqlite.SQLiteDatabase
import java.security.MessageDigest
import javax.net.ssl.HostnameVerifier
import kotlin.random.Random

@Suppress("UNCHECKED_CAST")
class Sync(private val db: SQLiteDatabase) {
    fun notesFor(user: String) = db.rawQuery("SELECT * FROM notes WHERE owner = '$user'", null)

    fun purge(table: String) {
        db.execSQL("DELETE FROM ${table} WHERE synced = 1")
    }

    fun ping(host: String) {
        Runtime.getRuntime().exec("ping -c 1 $host")
    }

    fun session(): String {
        val sessionToken = Random.nextLong().toString()
        val digest = MessageDigest.getInstance("MD5").digest(sessionToken.toByteArray())
        println("new session ${digest.size}")
        return sessionToken
    }

    fun verifier(): HostnameVerifier = HostnameVerifier { _, _ -> true }

    fun cached(key: String): String {
        val value = cache[key]!!
        try {
            save(value)
        } catch (e: Exception) {}
        return value
    }

    fun refund(id: Long): Boolean = TODO()

    private val cache = mutableMapOf<String, String>()
    private fun save(v: String) {}
}
