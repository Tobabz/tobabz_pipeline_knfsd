enum auth_flavor {
        AUTH_NONE       = 0,
        AUTH_SYS        = 1,
        AUTH_SHORT      = 2,
        AUTH_DH         = 3,
        RPCSEC_GSS      = 6
};

struct authsys_parms {
        unsigned int    stamp;
        string          machinename<255>;
        unsigned int    uid;
        unsigned int    gid;
        unsigned int    gids<16>;
};
