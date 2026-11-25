
const NFS_ACL_MAX_ENTRIES = 1024;

const NFSACL_ACL     = 0x0001;
const NFSACL_ACLCNT  = 0x0002;
const NFSACL_DFACL   = 0x0004;
const NFSACL_DFACLCNT = 0x0008;
const NFSACL_DEFAULT = 0x1000;

struct nfsace3 {
      unsigned int type;
      unsigned int id;
      unsigned int perm;
};

struct nfsacl3 {
      unsigned int aclcnt;
      nfsace3      ace<NFS_ACL_MAX_ENTRIES>;
};

struct GETACL3args {
      nfs_fh3      fh;
      unsigned int mask;
};

struct GETACL3resok {
      post_op_attr attr;
      unsigned int mask;
      nfsacl3      acl_access;
      nfsacl3      acl_default;
};

struct GETACL3resfail {
      post_op_attr attr;
};

union GETACL3res switch (nfsstat3 status) {
case NFS3_OK:
      GETACL3resok   resok;
default:
      GETACL3resfail resfail;
};

struct SETACL3args {
      nfs_fh3      fh;
      unsigned int mask;
      nfsacl3      acl_access;
      nfsacl3      acl_default;
};

struct SETACL3resok {
      post_op_attr attr;
};

struct SETACL3resfail {
      post_op_attr attr;
};

union SETACL3res switch (nfsstat3 status) {
case NFS3_OK:
      SETACL3resok   resok;
default:
      SETACL3resfail resfail;
};

program NFS_ACL_PROGRAM {
   version NFS_ACL_V3 {
      void       ACLPROC3_NULL(void)           = 0;
      GETACL3res ACLPROC3_GETACL(GETACL3args)  = 1;
      SETACL3res ACLPROC3_SETACL(SETACL3args)  = 2;
   } = 3;
} = 100227;
