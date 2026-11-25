

const XATTRKEY4MAXSIZE   = 255;
const XATTRVALUE4MAXSIZE = 65536;

enum netloc_type4 {
	NL4_NAME	= 1,
	NL4_URL		= 2,
	NL4_NETADDR	= 3
};

union netloc4 switch (netloc_type4 nl_type) {
 case NL4_NAME:		utf8str_cis	nl_name;
 case NL4_URL:		utf8str_cis	nl_url;
 case NL4_NETADDR:	netaddr4	nl_addr;
};

enum data_content4 {
	NFS4_CONTENT_DATA	= 0,
	NFS4_CONTENT_HOLE	= 1
};

struct COPY4args {
	stateid4	ca_src_stateid;
	stateid4	ca_dst_stateid;
	offset4		ca_src_offset;
	offset4		ca_dst_offset;
	length4		ca_count;
	bool		ca_consecutive;
	bool		ca_synchronous;
	netloc4		ca_source_server<>;
};

struct write_response4 {
	stateid4	wr_callback_id<1>;
	length4		wr_count;
	stable_how4	wr_committed;
	verifier4	wr_writeverf;
};

struct copy_requirements4 {
	bool		cr_consecutive;
	bool		cr_synchronous;
};

struct COPY4resok {
	write_response4		cr_response;
	copy_requirements4	cr_requirements;
};

union COPY4res switch (nfsstat4 cr_status) {
 case NFS4_OK:	COPY4resok	cr_resok4;
 default:	void;
};

struct COPY_NOTIFY4args {
	stateid4	cna_src_stateid;
	netloc4		cna_destination_server;
};

struct COPY_NOTIFY4resok {
	nfstime4	cnr_lease_time;
	stateid4	cnr_stateid;
	netloc4		cnr_source_server<>;
};

union COPY_NOTIFY4res switch (nfsstat4 cnr_status) {
 case NFS4_OK:	COPY_NOTIFY4resok	cnr_resok4;
 default:	void;
};

struct OFFLOAD_CANCEL4args {
	stateid4	oca_stateid;
};

struct OFFLOAD_CANCEL4res {
	nfsstat4	ocr_status;
};

struct OFFLOAD_STATUS4args {
	stateid4	osa_stateid;
};

struct OFFLOAD_STATUS4resok {
	length4		osr_count;
	nfsstat4	osr_complete<1>;
};

union OFFLOAD_STATUS4res switch (nfsstat4 osr_status) {
 case NFS4_OK:	OFFLOAD_STATUS4resok	osr_resok4;
 default:	void;
};

struct CLONE4args {
	stateid4	cl_src_stateid;
	stateid4	cl_dst_stateid;
	offset4		cl_src_offset;
	offset4		cl_dst_offset;
	length4		cl_count;
};

struct CLONE4res {
	nfsstat4	cl_status;
};

struct SEEK4args {
	stateid4	sa_stateid;
	offset4		sa_offset;
	data_content4	sa_what;
};

struct SEEK4resok {
	bool		sr_eof;
	offset4		sr_offset;
};

union SEEK4res switch (nfsstat4 sa_status) {
 case NFS4_OK:	SEEK4resok	sr_resok4;
 default:	void;
};

struct ALLOCATE4args {
	stateid4	aa_stateid;
	offset4		aa_offset;
	length4		aa_length;
};

struct ALLOCATE4res {
	nfsstat4	ar_status;
};

struct DEALLOCATE4args {
	stateid4	da_stateid;
	offset4		da_offset;
	length4		da_length;
};

struct DEALLOCATE4res {
	nfsstat4	dr_status;
};

struct READ_PLUS4args {
	stateid4	rpa_stateid;
	offset4		rpa_offset;
	count4		rpa_count;
};

struct data4 {
	offset4		d_offset;
	opaque		d_data<>;
};

struct data_info4 {
	offset4		di_offset;
	length4		di_length;
};

union read_plus_content switch (data_content4 rpc_content) {
 case NFS4_CONTENT_DATA:	data4		rpc_data;
 case NFS4_CONTENT_HOLE:	data_info4	rpc_hole;
 default:			void;
};

struct read_plus_res4 {
	bool			rpr_eof;
	read_plus_content	rpr_contents<>;
};

union READ_PLUS4res switch (nfsstat4 rp_status) {
 case NFS4_OK:	read_plus_res4	rp_resok4;
 default:	void;
};

typedef string	xattrkey4<XATTRKEY4MAXSIZE>;
typedef opaque	xattrvalue4<XATTRVALUE4MAXSIZE>;

enum setxattr_option4 {
	SETXATTR4_EITHER	= 0,
	SETXATTR4_CREATE	= 1,
	SETXATTR4_REPLACE	= 2
};

struct GETXATTR4args {
	xattrkey4	ga_name;
};

union GETXATTR4res switch (nfsstat4 gxr_status) {
 case NFS4_OK:	xattrvalue4	gxr_value;
 default:	void;
};

struct SETXATTR4args {
	setxattr_option4	sa_option;
	xattrkey4		sa_key;
	xattrvalue4		sa_value;
};

union SETXATTR4res switch (nfsstat4 sxr_status) {
 case NFS4_OK:	change_info4	sxr_info;
 default:	void;
};

struct LISTXATTRS4args {
	nfs_cookie4	la_cookie;
	count4		la_maxcount;
};

struct LISTXATTRS4resok {
	nfs_cookie4	lxr_cookie;
	xattrkey4	lxr_names<>;
	bool		lxr_eof;
};

union LISTXATTRS4res switch (nfsstat4 lxr_status) {
 case NFS4_OK:	LISTXATTRS4resok	lxr_value;
 default:	void;
};

struct REMOVEXATTR4args {
	xattrkey4	ra_name;
};

union REMOVEXATTR4res switch (nfsstat4 rxr_status) {
 case NFS4_OK:	change_info4	rxr_info;
 default:	void;
};

enum nfs_opnum4__extend {
	OP_ALLOCATE	= 59,
	OP_COPY		= 60,
	OP_COPY_NOTIFY	= 61,
	OP_DEALLOCATE	= 62,
	OP_IO_ADVISE	= 63,
	OP_LAYOUTERROR	= 64,
	OP_LAYOUTSTATS	= 65,
	OP_OFFLOAD_CANCEL = 66,
	OP_OFFLOAD_STATUS = 67,
	OP_READ_PLUS	= 68,
	OP_SEEK		= 69,
	OP_WRITE_SAME	= 70,
	OP_CLONE	= 71,
	OP_GETXATTR	= 72,
	OP_SETXATTR	= 73,
	OP_LISTXATTRS	= 74,
	OP_REMOVEXATTR	= 75
};

union nfs_argop4__extend switch (nfs_opnum4 argop) {
 case OP_ALLOCATE:		ALLOCATE4args		opallocate;
 case OP_COPY:			COPY4args		opcopy;
 case OP_COPY_NOTIFY:		COPY_NOTIFY4args	opcopy_notify;
 case OP_DEALLOCATE:		DEALLOCATE4args		opdeallocate;
 case OP_OFFLOAD_CANCEL:	OFFLOAD_CANCEL4args	opoffload_cancel;
 case OP_OFFLOAD_STATUS:	OFFLOAD_STATUS4args	opoffload_status;
 case OP_READ_PLUS:		READ_PLUS4args		opread_plus;
 case OP_SEEK:			SEEK4args		opseek;
 case OP_CLONE:			CLONE4args		opclone;
 case OP_GETXATTR:		GETXATTR4args		opgetxattr;
 case OP_SETXATTR:		SETXATTR4args		opsetxattr;
 case OP_LISTXATTRS:		LISTXATTRS4args		oplistxattrs;
 case OP_REMOVEXATTR:		REMOVEXATTR4args	opremovexattr;
};

union nfs_resop4__extend switch (nfs_opnum4 resop) {
 case OP_ALLOCATE:		ALLOCATE4res		opallocate;
 case OP_COPY:			COPY4res		opcopy;
 case OP_COPY_NOTIFY:		COPY_NOTIFY4res		opcopy_notify;
 case OP_DEALLOCATE:		DEALLOCATE4res		opdeallocate;
 case OP_OFFLOAD_CANCEL:	OFFLOAD_CANCEL4res	opoffload_cancel;
 case OP_OFFLOAD_STATUS:	OFFLOAD_STATUS4res	opoffload_status;
 case OP_READ_PLUS:		READ_PLUS4res		opread_plus;
 case OP_SEEK:			SEEK4res		opseek;
 case OP_CLONE:			CLONE4res		opclone;
 case OP_GETXATTR:		GETXATTR4res		opgetxattr;
 case OP_SETXATTR:		SETXATTR4res		opsetxattr;
 case OP_LISTXATTRS:		LISTXATTRS4res		oplistxattrs;
 case OP_REMOVEXATTR:		REMOVEXATTR4res		opremovexattr;
};
