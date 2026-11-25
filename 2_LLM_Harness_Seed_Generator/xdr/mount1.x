const MNTPATHLEN = 1024;
const MNTNAMLEN = 255;
const FHSIZE = 32;

typedef opaque fhandle[FHSIZE];

union fhstatus switch (unsigned int status) {
case 0:
        fhandle directory;
default:
        void;
};

typedef string dirpath<MNTPATHLEN>;
typedef string name<MNTNAMLEN>;

program MOUNTPROG {
        version MOUNTVERS {
                void            MOUNTPROC_NULL(void)    = 0;
                fhstatus        MOUNTPROC_MNT(dirpath)  = 1;
                void            MOUNTPROC_UMNT(dirpath) = 3;
        } = 1;
} = 100005;
