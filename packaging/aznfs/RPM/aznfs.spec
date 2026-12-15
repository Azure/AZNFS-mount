Name: AZNFS_PACKAGE_NAME
Version: x.y.z
Release: 1
Summary: Mount helper program for Azure Blob NFS mounts, providing a secure communication channel for Azure File NFS mounts, and supporting the Turbo NFS client
License: MIT
URL: https://github.com/Azure/AZNFS-mount/blob/main/README.md
%if 0%{?custom_stunnel}
Requires: bash, PROCPS_PACKAGE_NAME, conntrack-tools, iptables, bind-utils, iproute, util-linux, nfs-utils, NETCAT_PACKAGE_NAME, newt, net-tools, binutils, kernel-headers, openssl, openssl-devel, gcc, make, wget, logrotate
Recommends: build-essential

%elif 0%{?azurelinux_build}
Requires: bash, PROCPS_PACKAGE_NAME, conntrack-tools, iptables, bind-utils, iproute, util-linux, nfs-utils, NETCAT_PACKAGE_NAME, newt, stunnel, net-tools, jemalloc, libasan, fuse3, logrotate

%else
Requires: bash, PROCPS_PACKAGE_NAME, conntrack-tools, iptables, bind-utils, iproute, util-linux, nfs-utils, NETCAT_PACKAGE_NAME, newt, stunnel, net-tools, logrotate
%endif

#
# We bundle some libs under /opt/microsoft/aznfs/libs/ which are to be used by /sbin/aznfsclient.
# This allows us to not have dependency on the libs provided by the distro thus making us agnostic of the distro and the
# same binary correctly works on all distros regardless of the glibc version (and/or other libs) used by the distro.
# We do this as some of the libs that we use do not have a static version.
# With the __provides_exclude_from directive we tell the RPM package manager to leave these libs alone for our use
# and not confuse other packages with those. Since we are self sufficient and we don't need any libs from the system,
# we use the __requires_exclude_from directive to tell the package manager.
#
%if !0%{?azurelinux_build}
%global __provides_exclude_from ^/opt/microsoft/aznfs/libs/.*\.so.*$
%global __requires_exclude_from ^(/opt/microsoft/aznfs/libs/.*\.so.*|/sbin/aznfsclient)$
%endif

%description
Mount helper program for Azure Blob NFS mounts, providing a secure communication channel for Azure File NFS mounts, and supporting the Turbo NFS client

%prep
mkdir -p ${STG_DIR}/RPM_DIR/root/rpmbuild/SOURCES/
tar -xzvf ${STG_DIR}/AZNFS_PACKAGE_NAME-${RELEASE_NUMBER}-1.BUILD_ARCH.tar.gz -C ${STG_DIR}/RPM_DIR/

%files
/usr/sbin/aznfswatchdog
/usr/sbin/aznfswatchdogv4
/sbin/mount.aznfs
/opt/microsoft/aznfs/common.sh
/opt/microsoft/aznfs/mountscript.sh
/opt/microsoft/aznfs/nfsv3mountscript.sh
/opt/microsoft/aznfs/nfsv4mountscript.sh
/opt/microsoft/aznfs/aznfs_install.sh
/lib/systemd/system/aznfswatchdog.service
/lib/systemd/system/aznfswatchdogv4.service
%if !0%{?azurelinux_build}
OPT_LIBS
%endif
/opt/microsoft/aznfs/sample-turbo-config.yaml
/sbin/aznfsclient
/usr/libexec/nfs-foresight

%pre
init="$(ps -q 1 -o comm=)"
if [ "$init" != "systemd" ]; then
	echo "Cannot install this package on a non-systemd system!"
	exit 1
fi

#
# Remove $1 only if it is the directory mktemp creates below to build stunnel in,
# anything else is left alone.
#
is_stunnel_build_dir()
{
	[[ "$1" =~ ^/tmp/aznfs-stunnel\.[A-Za-z0-9]{10}$ ]] && [ -d "$1" ] && [ ! -L "$1" ]
}

cleanup_stunnel_files()
{
	local build_dir=$1
	cd /
	if is_stunnel_build_dir "$build_dir"; then
		rm -rf "${build_dir}"
	fi
}

# Function to check if stunnel meets minimum version requirement
check_stunnel_version() {
    local required_version="5.40"

    if command -v stunnel >/dev/null 2>&1; then
        # Get installed stunnel version
        installed_version=$(stunnel -version 2>&1 | grep -Eo 'stunnel [0-9]+\.[0-9]+' | awk '{print $2}')

        if [ -n "$installed_version" ]; then
            echo "Found stunnel version: $installed_version"

            # Compare versions using sort -V (version sort)
            # If required_version appears first when sorted, installed version is >= required
            if [ "$(printf '%s\n' "$required_version" "$installed_version" | sort -V | head -n1)" = "$required_version" ]; then
                echo "stunnel version $installed_version meets minimum requirement ($required_version)"
                return 0  # Success - version is adequate
            else
                echo "stunnel version $installed_version is below minimum requirement ($required_version)"
                return 1  # Failure - version is too old
            fi
        else
            echo "Could not determine stunnel version"
            return 1  # Failure - version unknown
        fi
    else
        echo "stunnel is not installed"
        return 1  # Failure - not installed
    fi
}

# Default stunnel package version on RedHat 7 and Centos 7 is not compatible with aznfs.
if [[ "$(grep '^VERSION_ID=' /etc/os-release | cut -d'=' -f2 | tr -d '"' | cut -d'.' -f1)" -eq 7 ]]; then
	if check_stunnel_version; then
        echo "Using existing stunnel installation"
	else
		# Install stunnel from source.
		echo "Installing stunnel from source"

		#
		# stunnel-latest.tar.gz is verified against the SHA-256 the stunnel
		# maintainers publish next to it, stunnel-latest.tar.gz.sha256, which
		# is downloaded first. A mismatch, f.e. a corrupt download or a new
		# release landing in between the two downloads, stops the install.
		#
		# All of it happens in a private directory that only root can access, so
		# nobody else can supply or modify what gets built and installed here as root.
		#
		stunnel_url="https://www.stunnel.org/downloads/stunnel-latest.tar.gz"

		build_dir=$(mktemp -d /tmp/aznfs-stunnel.XXXXXXXXXX)
		if [ $? -ne 0 ] || ! is_stunnel_build_dir "$build_dir"; then
			echo "Failed to create a directory to build stunnel in. Please install stunnel and try again."
			exit 1
		fi

		#
		# mktemp creates it fresh, owned by us and accessible only to us. Make
		# sure of it, as everything from the checksum check to the build relies
		# on nobody else being able to add, replace or modify files in it.
		#
		if [ "$(stat -c '%%u %%a' "$build_dir")" != "$(id -u) 700" ]; then
			echo "Directory to build stunnel in is not private. Please install stunnel and try again."
			cleanup_stunnel_files "$build_dir"
			exit 1
		fi
		stunnel_tarball="${build_dir}/stunnel-latest.tar.gz"
		stunnel_checksum="${stunnel_tarball}.sha256"

		wget -q -O "$stunnel_checksum" "${stunnel_url}.sha256"
		if [ $? -ne 0 ]; then
			echo "Failed to download stunnel source code checksum. Please install stunnel and try again."
			cleanup_stunnel_files "$build_dir"
			exit 1
		fi

		wget -q -O "$stunnel_tarball" "$stunnel_url"
		if [ $? -ne 0 ]; then
			echo "Failed to download stunnel source code. Please install stunnel and try again."
			cleanup_stunnel_files "$build_dir"
			exit 1
		fi

		#
		# The checksum file names the versioned tarball, stunnel-<version>.tar.gz,
		# so compare the hash itself rather than using "sha256sum -c".
		#
		expected_sha256=$(awk 'NR == 1 { print tolower($1) }' "$stunnel_checksum")
		actual_sha256=$(sha256sum "$stunnel_tarball" | awk '{ print $1 }')
		if ! [[ "$expected_sha256" =~ ^[0-9a-f]{64}$ ]] || [ "$expected_sha256" != "$actual_sha256" ]; then
			echo "Checksum verification of the stunnel source code failed. Please install stunnel and try again."
			cleanup_stunnel_files "$build_dir"
			exit 1
		fi

		stunnel_dir=$(tar -tzf "$stunnel_tarball" | head -n 1 | cut -f1 -d'/')

		# Owned by root regardless of the owner recorded in the archive.
		tar --no-same-owner -xzf "$stunnel_tarball" -C "$build_dir"
		if [ $? -ne 0 ] || [ -z "$stunnel_dir" ] || [ "$stunnel_dir" = "." ] || [ "$stunnel_dir" = ".." ] ||
		   [ ! -d "${build_dir}/${stunnel_dir}" ]; then
			echo "Failed to extract stunnel tarball. Please install stunnel and try again."
			cleanup_stunnel_files "$build_dir"
			exit 1
		fi

		cd "${build_dir}/${stunnel_dir}"
		./configure
		if [ $? -ne 0 ]; then
			echo "Failed to configure the build. Please install stunnel and try again."
			cleanup_stunnel_files "$build_dir"
			exit 1
		fi

		make
		if [ $? -ne 0 ]; then
			echo "Failed to build stunnel. Please install stunnel and try again."
			cleanup_stunnel_files "$build_dir"
			exit 1
		fi

		make install
		if [ $? -ne 0 ]; then
			echo "Failed to install stunnel. Please install stunnel and try again."
			cleanup_stunnel_files "$build_dir"
			exit 1
		fi

		cleanup_stunnel_files "$build_dir"

		# Remove the old link and create a symlink to stunnel binary.
		[ -f /bin/stunnel ] && mv /bin/stunnel /bin/stunnel.old
		ln -sf /usr/local/bin/stunnel /bin/stunnel

		if command -v stunnel >/dev/null 2>&1; then
			echo "Successfully installed stunnel version ${stunnel_dir}"
			rm -f /bin/stunnel.old
		else
			echo "Failed to install stunnel version ${stunnel_dir}. Please install stunnel and try again."
			mv /bin/stunnel.old /bin/stunnel > /dev/null 2>&1
			exit 1
		fi
	fi
fi

flag_file="/tmp/.update_in_progress_from_watchdog.flag"

if [ -f "$flag_file" ]; then
	# Get the PID of aznfswatchdog.
	aznfswatchdog_pid=$(pgrep -x aznfswatchdog)
	
	# Read the PID from the flag file.
	aznfswatchdog_pid_inside_flag=$(cat "$flag_file")
	
	if [ "$aznfswatchdog_pid" != "$aznfswatchdog_pid_inside_flag" ]; then
		# The flag file is stale, remove it.
		rm -f "$flag_file"
		echo "Removed stale flag file"
	fi
fi

# In case of manual upgrade, stop the watchdog before proceeding.
if [ $1 == 2 ] && [ ! -f "$flag_file" ]; then
        systemctl stop aznfswatchdog
        systemctl disable aznfswatchdog

        systemctl stop aznfswatchdogv4
        systemctl disable aznfswatchdogv4

        echo "Stopped aznfs watchdog service"
fi


%post

FLAG_FILE="/tmp/.update_in_progress_from_watchdog.flag"
CONFIG_FILE="/opt/microsoft/aznfs/data/config"
AUTO_UPDATE_AZNFS="false"

parse_user_config()
{
    if [ ! -f "$CONFIG_FILE" ]; then
        echo "[BUG] $CONFIG_FILE not found, proceeding with default values..."
        return
    fi

    # Read the value of AUTO_UPDATE_AZNFS from the configuration file and convert to lowercase for easy comparison later.
    AUTO_UPDATE_AZNFS=$(egrep -o '^AUTO_UPDATE_AZNFS[[:space:]]*=[[:space:]]*[^[:space:]]*' "$CONFIG_FILE" | tr -d '[:blank:]' | cut -d '=' -f2)
    AUTO_UPDATE_AZNFS=${AUTO_UPDATE_AZNFS,,}
}

user_consent_for_auto_update()
{
    parse_user_config

    if [ "$AUTO_UPDATE_AZNFS" == "true" ]; then
        return
    fi

    sed -i '/AUTO_UPDATE_AZNFS/d' "$CONFIG_FILE"

    if [ "$AZNFS_NONINTERACTIVE_INSTALL" == "1" ]; then
        echo "AUTO_UPDATE_AZNFS=true" >> "$CONFIG_FILE"
        return
    fi

    title="Enable auto update for AZNFS mount helper"
    auto_update_prompt=$(cat << EOF
    Stay up-to-date with the latest features, improvements, and security patches!

    AUTO-UPDATE WILL JUST UPDATE THE MOUNT HELPER BINARY AND WILL NOT CAUSE ANY DISRUPTION TO MOUNTED SHARES.

    We recommend enabling automatic updates for the best/seamless AZNFS experience.

    You can turn off auto-update at any time from /opt/microsoft/aznfs/data/config.
EOF
)

    if whiptail --title "$title" --yesno "$auto_update_prompt" 0 0 > /dev/tty; then
        echo "AUTO_UPDATE_AZNFS=true" >> "$CONFIG_FILE"
    else
        echo "AUTO_UPDATE_AZNFS=false" >> "$CONFIG_FILE"
    fi
}

# Set appropriate permissions.
chmod 0755 /opt/microsoft/aznfs/
chmod 0755 /usr/sbin/aznfswatchdog
chmod 0755 /usr/sbin/aznfswatchdogv4
chmod 0755 /opt/microsoft/aznfs/mountscript.sh
chmod 0755 /opt/microsoft/aznfs/nfsv3mountscript.sh
chmod 0755 /opt/microsoft/aznfs/nfsv4mountscript.sh
chmod 0755 /opt/microsoft/aznfs/aznfs_install.sh
chmod 0644 /opt/microsoft/aznfs/common.sh

# mount.aznfs must be run by root.
chmod 0755 /sbin/mount.aznfs

# Create data directory for holding mountmap and log file. 
mkdir -p /opt/microsoft/aznfs/data
chmod 0755 /opt/microsoft/aznfs/data

# Create log directory under /etc/stunnel to store stunnel logs
mkdir -p /etc/stunnel/microsoft/aznfs/nfsv4_fileShare/logs
chmod 0644 /etc/stunnel/microsoft/aznfs/nfsv4_fileShare/logs

# In case of upgrade.
if [ $1 == 2 ]; then
	# Move the mountmap, aznfs.log and randbytes files to new path in case these files exists and package is being upgraded.
	if [ -f /opt/microsoft/aznfs/mountmap ]; then
	        chattr -f -i /opt/microsoft/aznfs/mountmap
	        mv -vf /opt/microsoft/aznfs/mountmap /opt/microsoft/aznfs/data/
	        chattr -f +i /opt/microsoft/aznfs/data/mountmap
	fi

	if [ -f /opt/microsoft/aznfs/aznfs.log ]; then
	        mv -vf /opt/microsoft/aznfs/aznfs.log /opt/microsoft/aznfs/data/
	fi

	if [ -f /opt/microsoft/aznfs/randbytes ]; then
	        chattr -f -i /opt/microsoft/aznfs/randbytes
	        mv -vf /opt/microsoft/aznfs/randbytes /opt/microsoft/aznfs/data/
	        chattr -f +i /opt/microsoft/aznfs/data/randbytes
	fi
fi

# Move the turbo sample config file to optdirdata if it exists.
if [ -f /opt/microsoft/aznfs/sample-turbo-config.yaml ]; then
	# chattr if sample config already present (needed for upgrade)
        if [ -f /opt/microsoft/aznfs/data/sample-turbo-config.yaml ]; then
                chattr -f -i /opt/microsoft/aznfs/data/sample-turbo-config.yaml
        fi
        mv -vf /opt/microsoft/aznfs/sample-turbo-config.yaml /opt/microsoft/aznfs/data/
        chattr -f +i /opt/microsoft/aznfs/data/sample-turbo-config.yaml
fi

# Check if the config file exists; if not, create it.
if [ ! -f "$CONFIG_FILE" ]; then
        # Create the config file and set default AUTO_UPDATE_AZNFS=false inside it.
        echo "AUTO_UPDATE_AZNFS=false" > "$CONFIG_FILE"
        echo "# Uncomment to log NFSv4 (incl. stunnel) to files in this directory (rotated via logrotate) instead of syslog." >> "$CONFIG_FILE"
        echo "#AZNFS_LOGDIR=/var/log/aznfs" >> "$CONFIG_FILE"
        echo "# Size at which those log files are rotated (7 copies kept), a number followed by k, M or G." >> "$CONFIG_FILE"
        echo "#AZNFS_LOGROTATE_SIZE=20M" >> "$CONFIG_FILE"

        # Set the permissions for the config file.
        chmod 0644 "$CONFIG_FILE"
fi

#
# If it's an auto update triggered by aznfswatchdog, don't restart watchdog.
# Additionally, ask user about auto update configuration.
#
if [ ! -f "$FLAG_FILE" ]; then
        user_consent_for_auto_update

		# Wanted by watchdog service
		systemctl enable nfs-client.target

        # Start watchdog service for NFSv3
        systemctl daemon-reload
        systemctl enable aznfswatchdog
        systemctl start aznfswatchdog

        # Start watchdog service for NFSv4
        systemctl enable aznfswatchdogv4
        systemctl start aznfswatchdogv4
else
        # Clean up the update in progress flag file.
        rm -f "$FLAG_FILE"
fi


if [ "DISTRO" != "suse" -a ! -f /etc/centos-release ]; then
	echo 	
	echo "*******************************************************************"
	echo "Do not uninstall AZNFS while you have active aznfs mounts!"
	echo "Doing so may lead to broken AZNFS package with unmet dependencies."
	echo "If you want to uninstall AZNFS make sure you unmount all aznfs mounts."
	echo "********************************************************************"
	echo
fi

%posttrans
# nfs-foresight: pick the variant for this host after the old package's files are erased.
# Never enables or starts it; always exits 0.
/usr/libexec/nfs-foresight/foresight-gate.sh install

%preun
# In case of purge/remove.
RED="\e[2;31m"
NORMAL="\e[0m"
if [ $1 == 0 ]; then
	# Verify if any existing mounts are there, warn the user about this.
	existing_mounts_v3=$(cat /opt/microsoft/aznfs/data/mountmap 2>/dev/null | egrep '^\S+' | wc -l)
	existing_mounts_v4=$(cat /opt/microsoft/aznfs/data/mountmapv4 2>/dev/null | egrep '^\S+' | wc -l)
	if [ $existing_mounts_v3 -ne 0 -o $existing_mounts_v4 -ne 0 ]; then
		echo
		echo -e "${RED}There are existing Azure Blob/Files NFS mounts using aznfs mount helper, they will not be tracked!" > /dev/tty
		echo -n -e "Are you sure you want to continue? [y/N]${NORMAL} " > /dev/tty
		read -n 1 result < /dev/tty
		echo
		if [ "$result" != "y" -a "$result" != "Y" ]; then
			echo "Removal aborted!"
			if [ "DISTRO" != "suse" -a ! -f /etc/centos-release ]; then
				echo
				echo "*******************************************************************"
				echo "Unfortunately some of the anzfs dependencies may have been uninstalled."
				echo "aznfs mounts may be affected and new aznfs shares cannot be mounted."
				echo "To fix this, run the below command to install dependencies:"
				echo "INSTALL_CMD install conntrack-tools iptables bind-utils iproute util-linux nfs-utils NETCAT_PACKAGE_NAME stunnel net-tools logrotate"
				echo "*******************************************************************"
				echo
			fi
			exit 1
		fi
	fi

	# Stop aznfswatchdog in case of removing the package.
	systemctl stop aznfswatchdog
	systemctl disable aznfswatchdog

	systemctl stop aznfswatchdogv4
	systemctl disable aznfswatchdogv4

	echo "Stopped aznfswatchdog service"

	# nfs-foresight: stop, disable and unlink it.
	/usr/libexec/nfs-foresight/foresight-gate.sh remove

	# %files: These files are deleted during uninstallation after %preun and before %postun
	if [ -f /opt/microsoft/aznfs/data/sample-turbo-config.yaml ]; then
		chattr -f -i /opt/microsoft/aznfs/data/sample-turbo-config.yaml
		mv -vf /opt/microsoft/aznfs/data/sample-turbo-config.yaml /opt/microsoft/aznfs/
	fi
fi

%postun
# In case of purge/remove.
if [ $1 == 0 ]; then
	chattr -i -f /opt/microsoft/aznfs/data/mountmap
	chattr -i -f /opt/microsoft/aznfs/data/randbytes
	chattr -i -f /opt/microsoft/aznfs/data/mountmapv4
	chattr -i -f /opt/microsoft/aznfs/data/mountmapv4notls
	rm -rf /opt/microsoft/aznfs
	grep -q '^# Generated by aznfs' /etc/logrotate.d/aznfs 2>/dev/null && rm -f /etc/logrotate.d/aznfs
	chattr -i -f /etc/stunnel/microsoft/aznfs/nfsv4_fileShare/stunnel*
	rm -rf /etc/stunnel/microsoft
	rm -rf /run/aznfs
	rm -rf /var/log/aznfs
	# nfs-foresight: keep the config only if a standalone install still uses it.
	[ -e /usr/sbin/nfs-foresight ] || rm -rf /etc/nfs-foresight
fi