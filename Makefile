ccflags-y := -D'pr_fmt(fmt)=KBUILD_MODNAME ": " fmt'
ccflags-y += -include $(src)/compat.h
ccflags-$(CONFIG_WIREGUARD_DEBUG) += -DDEBUG
# The trie walks keep a 129-entry node stack (1,032 bytes, IPv6 depth); they are not recursive.
CFLAGS_allowedips.o += -Wframe-larger-than=1280
wireguard-y := main.o
wireguard-y += noise.o
wireguard-y += device.o
wireguard-y += peer.o
wireguard-y += timers.o
wireguard-y += queueing.o
wireguard-y += send.o
wireguard-y += receive.o
wireguard-y += socket.o
wireguard-y += peerlookup.o
wireguard-y += allowedips.o
wireguard-y += allowedroutes.o
wireguard-y += ratelimiter.o
wireguard-y += cookie.o
wireguard-y += netlink.o generated/netlink.o
obj-$(CONFIG_WIREGUARD) := wireguard.o
