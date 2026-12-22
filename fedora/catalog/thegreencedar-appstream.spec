Name:           thegreencedar-appstream
Version:        1.0
Release:        1%{?dist}
Summary:        Software center listings for BatCave and Speakerdesk
License:        MIT
URL:            https://github.com/TheGreenCedar/LinuxRelease
Source0:        %{name}-%{version}.tar.gz
BuildArch:      noarch

%description
AppStream catalog and icons for the signed Fedora packages in the
thegreencedar/linux COPR repository. Enable that repository to install
BatCave Monitor and Speakerdesk from KDE Discover or GNOME Software.

%prep
%autosetup

%build

%install
mkdir -p %{buildroot}%{_datadir}
cp -a swcatalog %{buildroot}%{_datadir}/

%files
%license LICENSE.*
%{_datadir}/swcatalog/xml/thegreencedar-linux.xml.gz
%{_datadir}/swcatalog/icons/thegreencedar-linux/

%changelog
* Tue Dec 22 2026 TheGreenCedar - 1.0-1
- Include both Fedora application listings and cached icons.
