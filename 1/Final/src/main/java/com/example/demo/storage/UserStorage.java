package com.example.demo.storage;

import com.example.demo.model.UserAccount;
import org.springframework.stereotype.Component;
import java.util.Locale;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;

@Component
public class UserStorage {
    private final ConcurrentMap<String, UserAccount> users = new ConcurrentHashMap<>();
    public UserAccount find(String username) { return users.get(normalize(username)); }
    public boolean add(UserAccount user) { return users.putIfAbsent(normalize(user.username()), user) == null; }
    private String normalize(String username) { return username.trim().toLowerCase(Locale.ROOT); }
}
