FROM golang:1.22-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY relay ./relay
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/capdrop-relay ./relay

FROM scratch
COPY --from=build /out/capdrop-relay /capdrop-relay
EXPOSE 8080
ENTRYPOINT ["/capdrop-relay"]
