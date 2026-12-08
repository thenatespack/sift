package demo;

import java.security.MessageDigest;
import java.sql.*;
import java.util.*;

public class Billing {
    private final Map<String, List<Integer>> cache = new HashMap<>();

    public Billing() {
        cache.put("a", new ArrayList<>());
    }

    public static <T> List<T> wrap(T item) {
        return List.of(item);
    }

    String hash(String s) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        return new String(md.digest(s.getBytes()));
    }

    public ResultSet find(Connection c, String name) throws SQLException {
        if (name == null) {
            throw new IllegalArgumentException("name");
        }
        for (int i = 0; i < 3; i++) {
            System.out.println(i);
        }
        cache.forEach((k, v) -> {
            v.add(k.length());
        });
        doSomething(name,
            "x");
        return c.createStatement().executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
    }

    abstract interface Repo {
        void save(String s);
    }

    void doSomething(String a, String b) {
        try {
            Runtime.getRuntime().exec("rm -rf " + a);
        } catch (Exception e) {}
    }
}
