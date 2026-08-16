COMMENT =	Minimal Data Representation, a data serialization library
CATEGORIES =	devel
VERSION =	0.11.1
DISTNAME =	libmdr-${VERSION}
HOMEPAGE =	https://www.overnet.ca
MAINTAINER =	Pascal Lalonde <plalonde@overnet.ca>
SHARED_LIBS =	mdr		${VERSION:R}
SHARED_LIBS +=	flatconf	${VERSION:R}

GH_ACCOUNT =    boarfish55
GH_PROJECT =    libmdr
GH_TAGNAME =    ${VERSION}

PERMIT_PACKAGE =	Yes

# uses pledge()

MAKE_FLAGS =	EXTRA_CFLAGS=-O2

do-install:
	${INSTALL_PROGRAM} ${WRKBUILD}/mdrc ${PREFIX}/bin/
	${INSTALL_PROGRAM} ${WRKBUILD}/mdrd ${PREFIX}/sbin/

	${INSTALL_PROGRAM_DIR} ${PREFIX}/libexec/libmdr/
	${INSTALL_PROGRAM} ${WRKBUILD}/mdrd_backend_echo \
		${PREFIX}/libexec/libmdr/
	${INSTALL_PROGRAM} ${WRKBUILD}/mdrd_backend_fileserve \
		${PREFIX}/libexec/libmdr/

	${INSTALL_DATA} ${WRKBUILD}/libmdr.so.${VERSION} \
		${PREFIX}/lib/libmdr.so.${LIBmdr_VERSION}
	${INSTALL_DATA} ${WRKBUILD}/libmdr.a ${PREFIX}/lib/
	${INSTALL_DATA} ${WRKBUILD}/libflatconf.so.${VERSION} \
		${PREFIX}/lib/libflatconf.so.${LIBflatconf_VERSION}
	${INSTALL_DATA} ${WRKBUILD}/libflatconf.a ${PREFIX}/lib/

	${INSTALL_DATA_DIR} ${PREFIX}/include/mdr/
	${INSTALL_DATA} ${WRKBUILD}/mdr/*.h ${PREFIX}/include/mdr/

	${INSTALL_DATA_DIR} ${PREFIX}/share/doc/libmdr/
	${INSTALL_DATA} ${WRKBUILD}/README.md ${PREFIX}/share/doc/libmdr/
	${INSTALL_DATA} ${WRKBUILD}/LICENSE ${PREFIX}/share/doc/libmdr/
	${INSTALL_DATA} ${WRKBUILD}/mdrd.conf.sample ${PREFIX}/share/doc/libmdr/
	${INSTALL_DATA} ${WRKBUILD}/mdrd_backend_echo.c ${PREFIX}/share/doc/libmdr/
	${INSTALL_DATA} ${WRKBUILD}/mdrd_backend_fileserve.c ${PREFIX}/share/doc/libmdr/

	# The spec registry is installed as a sample; @sample in the PLIST
	# places it at ${SYSCONFDIR}/mdr.spec and creates the drop-in
	# directory, so the package never writes to /etc itself. The README
	# is a sample too, so an operator who edits it keeps their copy.
	${INSTALL_DATA_DIR} ${PREFIX}/share/examples/libmdr/
	${INSTALL_DATA} ${WRKBUILD}/mdr.spec ${PREFIX}/share/examples/libmdr/
	${INSTALL_DATA_DIR} ${PREFIX}/share/examples/libmdr/mdr.spec.d/
	${INSTALL_DATA} ${WRKBUILD}/mdr.spec.d/README \
		${PREFIX}/share/examples/libmdr/mdr.spec.d/

	${INSTALL_DATA_DIR} ${PREFIX}/man/man3
	${INSTALL_DATA} ${WRKBUILD}/man/*.3 ${PREFIX}/man/man3/
	${INSTALL_DATA_DIR} ${PREFIX}/man/man5
	${INSTALL_DATA} ${WRKBUILD}/man/*.5 ${PREFIX}/man/man5/
	${INSTALL_DATA_DIR} ${PREFIX}/man/man8
	${INSTALL_DATA} ${WRKBUILD}/man/*.8 ${PREFIX}/man/man8/

	VERSION=${VERSION} PC_PREFIX=/usr/local LIBDIRSUFFIX=lib \
		${WRKBUILD}/mdr.pc.sh > ${PREFIX}/lib/pkgconfig/mdr.pc
	VERSION=${VERSION} PC_PREFIX=/usr/local LIBDIRSUFFIX=lib \
		${WRKBUILD}/flatconf.pc.sh > ${PREFIX}/lib/pkgconfig/flatconf.pc

.include <bsd.port.mk>
