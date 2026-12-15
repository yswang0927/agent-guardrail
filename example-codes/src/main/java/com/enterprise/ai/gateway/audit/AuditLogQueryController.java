package com.enterprise.ai.gateway.audit;

import org.springframework.data.domain.Sort;
import org.springframework.data.r2dbc.core.R2dbcEntityTemplate;
import org.springframework.data.relational.core.query.Criteria;
import org.springframework.data.relational.core.query.Query;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Flux;

/**
 * 安全审计日志查询接口 (便于安全运营与合规回溯)
 */
@RestController
@RequestMapping("/admin/audit")
public class AuditLogQueryController {

    private final R2dbcEntityTemplate r2dbcTemplate;

    public AuditLogQueryController(R2dbcEntityTemplate r2dbcTemplate) {
        this.r2dbcTemplate = r2dbcTemplate;
    }

    @GetMapping("/logs")
    public Flux<AuditLogEntity> listLogs(
            @RequestParam(required = false) String disposition,
            @RequestParam(required = false) String userId,
            @RequestParam(defaultValue = "50") int limit) {

        Criteria criteria = Criteria.empty();
        if (disposition != null && !disposition.isBlank()) {
            criteria = criteria.and("disposition").is(disposition);
        }
        if (userId != null && !userId.isBlank()) {
            criteria = criteria.and("user_id").is(userId);
        }

        Query query = Query.query(criteria)
                .sort(Sort.by(Sort.Direction.DESC, "created_at"))
                .limit(Math.min(limit, 200));

        return r2dbcTemplate.select(query, AuditLogEntity.class);
    }
}
