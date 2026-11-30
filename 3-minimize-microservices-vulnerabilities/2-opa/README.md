1. Links:
- How Netflix Is Solving Authorization Across Their Cloud [I] - Manish Mehta & Torin Sandall, Netflix (https://www.youtube.com/watch?v=R6tUNpRpdnY)
- Open Policy Agent in Skipper Ingress (https://engineering.zalando.com/posts/2024/12/open-policy-agent-in-skipper-ingress.html)
- Pinterest: OPA adopter details – integration Kafka-OPA được ghi nhận xử lý khoảng 400K QPS ở peak không caching, 8.5M QPS khi caching. 
- SAP: cách đồng bộ permission data từ PostgreSQL vào OPA (https://github.com/open-policy-agent/opa/blob/main/ADOPTERS.md)
- Goldman Sachs: áp dụng OPA cho multi-tenant Kubernetes
- LY Corporation – Large-scale Multi-tenant Kubernetes: 

- https://sbueringer.github.io/kubernetes/open-policy-agent-authorization-webhook/
- https://blog.mikesir87.io/2022/01/making-kubernetes-multi-tenant/#disqus_thread
- https://blog.mikesir87.io/2022/05/creating-landlord-for-multi-tenant-k8s/

Install:
```
# Find the given version of OPA from the release page.
export VERSION=v0.38.1
curl -L -o opa https://github.com/open-policy-agent/opa/releases/download/${VERSION}/opa_linux_amd64

chmod 755 ./opa

nohup ./opa run -s > /root/opa.log 2>&1 &
```