## Copyright (C) 2026 Chris Burdess <dog@gnu.org>
##
## This file is part of twist.
##
## Network tests.  Not part of 'make check'.  Run 'make check-integration'
## from the top directory.  A missing peer skips with exit 77.

## quickstep and foxtrot are installed, and the dynamic linker may not search
## their libdirs.  The libtool wrapper only adds the uninstalled libtwist.
AM_TESTS_ENVIRONMENT = \
	LD_LIBRARY_PATH="`$(PKG_CONFIG) --variable=libdir quickstep`:`$(PKG_CONFIG) --variable=libdir foxtrot`:$$LD_LIBRARY_PATH"; \
	export LD_LIBRARY_PATH;

TESTS = skip-network.sh smb.sh ssh-openssh.sh http-progress.sh env.sh proxy-https.sh ftps.sh http-request.sh ftp.sh http-unix.sh starttls.sh telnet.sh rtsp.sh http-status.sh http-negate.sh connect-timeout.sh redirect.sh hosts.sh output-file.sh http3-zone.sh limit-rate.sh proxy-auth.sh large-post.sh large-mail.sh large-put.sh large-put-h2.sh large-ws.sh tftp-put.sh ftp-put.sh imap-append.sh upload-glob.sh proxy-role.sh proxy-forward-tls.sh proxy-forward-share.sh tunnel-share.sh reuse.sh dns-ddr.sh dns-doq.sh dns-doh.sh tls-version.sh h3-masque.sh h3-pause.sh h3-many.sh http-resume.sh proxy-resolve.sh
check_SCRIPTS = skip-network.sh smb.sh ssh-openssh.sh http-progress.sh env.sh proxy-https.sh ftps.sh http-request.sh ftp.sh http-unix.sh starttls.sh telnet.sh rtsp.sh http-status.sh http-negate.sh connect-timeout.sh redirect.sh hosts.sh output-file.sh http3-zone.sh limit-rate.sh proxy-auth.sh large-post.sh large-mail.sh large-put.sh large-put-h2.sh large-ws.sh tftp-put.sh ftp-put.sh imap-append.sh upload-glob.sh proxy-role.sh proxy-forward-tls.sh proxy-forward-share.sh tunnel-share.sh reuse.sh dns-ddr.sh dns-doq.sh dns-doh.sh tls-version.sh h3-masque.sh h3-pause.sh h3-many.sh http-resume.sh proxy-resolve.sh

EXTRA_DIST = http-resume.sh proxy-resolve.sh h3-many.sh h3-pause.sh tls-version.sh dns-doq.sh doq-peer.py dns-doh.sh doh-peer.py smb.sh lab.sh lab-run.sh lab-init.sh dns-ddr.sh dns-peer.py h3-masque.sh h3-peer.py skip-network.sh ssh-openssh.sh http-progress.sh env.sh proxy-https.sh https-proxy.js proxy-peer.py ftps.sh http-request.sh ftp.sh http-unix.sh starttls.sh telnet.sh rtsp.sh http-status.sh http-negate.sh connect-timeout.sh redirect.sh hosts.sh output-file.sh http3-zone.sh limit-rate.sh proxy-auth.sh large-post.sh large-mail.sh large-put.sh large-put-h2.sh large-ws.sh tftp-put.sh ftp-put.sh imap-append.sh upload-glob.sh proxy-role.sh proxy-forward-tls.sh proxy-forward-share.sh tunnel-share.sh reuse.sh
