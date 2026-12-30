# A node in a container, to help the network: it forwards encrypted traffic of others.
# See docs/containers.md.
#
# The release workflow puts the programs of the release in the place of the first stage
# (--build-context build=...), so that image has the very same files.
FROM --platform=$BUILDPLATFORM golang:1.27.5@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS build
ARG TARGETARCH
WORKDIR /src
COPY . .
RUN go run ./tools/build "linux/$TARGETARCH" && mkdir "/$TARGETARCH" && tar -xzf dist/*.tar.gz -C "/$TARGETARCH" --strip-components=1

# No shell, no root, and the certificates that a reseed server needs.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
ARG TARGETARCH
COPY --from=build /$TARGETARCH/dwaalspoor-vpn /usr/local/bin/dwaalspoor-vpn
ENV DWAALSPOOR_DIR=/home/nonroot
VOLUME /home/nonroot
EXPOSE 4567/udp
HEALTHCHECK --start-period=30s CMD ["dwaalspoor-vpn", "peers"]
ENTRYPOINT ["dwaalspoor-vpn"]
CMD ["run", "--no-tun", "--port", "4567"]
