#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int helper(int x);   /* prototype: not a function body */

int login(const char *user, const char *input) {
    char buf[64];
    char name[32];
    gets(buf);
    strcpy(name, user);
    sprintf(buf, "user=%s", name);
    printf(input);
    scanf("%s", buf);
    printf("%s\n", input);
    int session_token = rand();
    return atoi(buf) + session_token;
}

void run(const char *host) {
    char cmd[256];
    snprintf(cmd, sizeof cmd, "ping %s", host);
    system(cmd);
}

static int helper(int x) {
    // TODO: bounds
    if (x > 0 && x < 10) {
        return x ? 1 : 2;
    }
    return 0;
}
