CC = cc
EXTRA_CFLAGS =
VERSION = 0.11.1
VERSION_MAJOR != echo ${VERSION} | cut -d. -f 1
CFLAGS = -Wall -Wmissing-prototypes -g ${EXTRA_CFLAGS}
INCLUDES = -I.
LIBS = -lcrypto -lssl
YACC=yacc
PREFIX ?= /usr/local
INSTALL_OWNER ?= root

SRCS = mdr.c mdrc.c mdrfserve.c mdr_mdrd.c mdr_tests.c flatconf.c idxheap.c \
       idxdllist.c tlsev.c util.c xlog.c

MDR_LIBOBJS = mdr.pic.o mdr_mdrd.pic.o tlsev.pic.o idxheap.pic.o \
	      idxdllist.pic.o util.pic.o xlog.pic.o mdr_reg.pic.o
MDR_AROBJS = mdr.o mdr_mdrd.o tlsev.o idxheap.o util.o xlog.o mdr_reg.o
MDRD_OBJS = mdrd.o idxheap.o idxdllist.o flatconf.o mdr.o mdr_mdrd.o mdrd_client.o \
	    tlsev.o util.o xlog.o mdr_reg.o
MDRC_OBJS = mdrc.o mdr.o mdr_reg.o util.o xlog.o
MDRFSERVE_OBJS = mdrfserve.o mdr.o mdr_reg.o util.o xlog.o
BE_ECHO_OBJS = mdrd_backend_echo.o idxdllist.o mdr.o mdr_mdrd.o xlog.o util.o \
	       mdr_reg.o
BE_FILESERVE_OBJS = mdrd_backend_fileserve.o idxdllist.o mdr.o mdr_mdrd.o xlog.o \
		    util.o mdr_reg.o
MDR_TESTS_OBJS = mdr_tests.o mdr.o util.o xlog.o mdr_reg.o
XLOG_TESTS_OBJS = xlog_tests.o xlog.o

all: .depend mdrc mdrfserve mdr_tests xlog_tests mdrd mdrd_backend_echo \
	mdrd_backend_fileserve \
	libmdr.a \
	libmdr.so.${VERSION} \
	libflatconf.a libflatconf.so.${VERSION}

.depend: ${SRCS}
	mkdep ${CFLAGS} ${INCLUDES} ${SRCS}

.SUFFIXES: .c .o .pic.o
.c.pic.o:
	${CC} ${CFLAGS} ${INCLUDES} -c -fPIC $< -o $@
.c.o:
	${CC} ${CFLAGS} ${INCLUDES} -c $< -o $@

libflatconf.a: flatconf.o
	ar cr $@ flatconf.o

libflatconf.so.${VERSION}: flatconf.pic.o
	${CC} -shared -Wl,-soname,libflatconf.so.${VERSION_MAJOR} \
		-o $@ flatconf.pic.o

libmdr.a: ${MDR_AROBJS}
	ar cr $@ ${MDR_AROBJS}

libmdr.so.${VERSION}: ${MDR_LIBOBJS}
	${CC} -shared -Wl,-soname,libmdr.so.${VERSION_MAJOR} \
		-o $@ ${MDR_LIBOBJS}

flatconf.c: flatconf.y mdr/flatconf.h
	${YACC} -p flatconf_yy -o flatconf.c flatconf.y

mdr_reg.c: mdr_reg.y mdr_reg.h
	${YACC} -p mdr_reg_yy -o mdr_reg.c mdr_reg.y

mdr_tests: ${MDR_TESTS_OBJS}
	${CC} ${CFLAGS} ${MDR_TESTS_OBJS} ${LIBS} -o $@

xlog_tests: ${XLOG_TESTS_OBJS}
	${CC} ${CFLAGS} ${XLOG_TESTS_OBJS} ${LIBS} -o $@

mdrc: ${MDRC_OBJS}
	${CC} ${CFLAGS} ${MDRC_OBJS} ${LIBS} -o $@

mdrfserve: ${MDRFSERVE_OBJS}
	${CC} ${CFLAGS} ${MDRFSERVE_OBJS} ${LIBS} -o $@

mdrd: ${MDRD_OBJS}
	${CC} ${CFLAGS} ${MDRD_OBJS} ${LIBS} -o $@

mdrd_backend_echo: ${BE_ECHO_OBJS}
	${CC} ${CFLAGS} ${BE_ECHO_OBJS} ${LIBS} -o $@

mdrd_backend_fileserve: ${BE_FILESERVE_OBJS}
	${CC} ${CFLAGS} ${BE_FILESERVE_OBJS} ${LIBS} -o $@

test: mdr_tests
	test -x /usr/bin/valgrind \
		&& valgrind --keep-stacktraces=alloc-and-free \
		--leak-check=full --track-origins=yes \
		--show-leak-kinds=all -s ./mdr_tests \
		|| ./mdr_tests

install: all
	install -d -o root -g bin -m 0755 ${PREFIX}/bin
	install -d -o root -g bin -m 0755 ${PREFIX}/sbin
	install -d -o root -g bin -m 0755 ${PREFIX}/lib
	install -d -o root -g bin -m 0755 ${PREFIX}/libexec/libmdr
	install -d -o root -g bin -m 0755 ${PREFIX}/share/doc/libmdr
	install -d -o root -g bin -m 0755 ${PREFIX}/man/man1
	install -d -o root -g bin -m 0755 ${PREFIX}/man/man3
	install -d -o root -g bin -m 0755 ${PREFIX}/man/man5
	install -d -o root -g bin -m 0755 ${PREFIX}/man/man8

	install -o root -g bin -m 0555 mdrc ${PREFIX}/bin/
	install -o root -g bin -m 0555 mdrfserve ${PREFIX}/bin/
	install -o root -g bin -m 0555 mdrd ${PREFIX}/sbin/
	install -o root -g bin -m 0555 mdrd_backend_echo ${PREFIX}/libexec/libmdr/
	install -o root -g bin -m 0555 mdrd_backend_fileserve ${PREFIX}/libexec/libmdr/
	install -o root -g bin -m 0444 libmdr.a ${PREFIX}/lib/
	install -o root -g bin -m 0444 libmdr.so.* ${PREFIX}/lib/
	install -o root -g bin -m 0444 libflatconf.a ${PREFIX}/lib/
	install -o root -g bin -m 0444 libflatconf.so.* ${PREFIX}/lib/
	install -o root -g bin -m 0444 README.md ${PREFIX}/share/doc/libmdr/
	install -o root -g bin -m 0444 LICENSE ${PREFIX}/share/doc/libmdr/
	install -o root -g bin -m 0444 mdrd.conf.sample ${PREFIX}/share/doc/libmdr/
	install -o root -g bin -m 0444 mdr.spec ${PREFIX}/share/doc/libmdr/
	install -o root -g bin -m 0444 man/*.1 ${PREFIX}/man/man1/
	install -o root -g bin -m 0444 man/*.3 ${PREFIX}/man/man3/
	install -o root -g bin -m 0444 man/*.5 ${PREFIX}/man/man5/
	install -o root -g bin -m 0444 man/*.8 ${PREFIX}/man/man8/

clean:
	rm -f *.o mdr_tests mdrc mdrfserve mdrd mdrd_backend_echo \
		mdrd_backend_fileserve flatconf.c *.core \
		.depend *.so.[0-9]* *.a *.tmp
