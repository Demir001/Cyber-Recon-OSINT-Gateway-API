/**
 * Güvenli Asenkron Yürütücü (Safe Async Executor)
 * Promise.allSettled mantığı ile çalışır, hata fırlatsa bile diğer modülleri çökertmez.
 * 
 * @param {string} moduleName - Hata loglaması için modül adı
 * @param {Function} promiseFunc - Yürütülecek asenkron fonksiyon
 * @returns {Promise<Object>} - Başarılı ise veri, başarısız ise standart hata objesi döner
 */
const safeExecute = async (moduleName, promiseFunc) => {
    try {
        const result = await promiseFunc();
        return {
            status: 'success',
            module: moduleName,
            data: result
        };
    } catch (error) {
        console.error(`[OSINT ERROR] Module: ${moduleName} - Error: ${error.message}`);
        return {
            status: 'error',
            module: moduleName,
            error: error.message,
            data: null
        };
    }
};

/**
 * Birden fazla OSINT fonksiyonunu paralel ve güvenli şekilde çalıştırır.
 * Biri çökse bile diğerleri çalışmaya devam eder ve sonuçları toplanır.
 * 
 * @param {Array<{name: string, func: Function}>} tasks - Çalıştırılacak görevler listesi
 * @returns {Promise<Object>} - Tüm sonuçların harmanlandığı obje
 */
const executeBatch = async (tasks) => {
    const promises = tasks.map(task => safeExecute(task.name, task.func));
    const results = await Promise.allSettled(promises);
    
    const aggregatedData = {};
    
    results.forEach((result, index) => {
        const taskName = tasks[index].name;
        if (result.status === 'fulfilled') {
            aggregatedData[taskName] = result.value;
        } else {
            // Promise.allSettled kendi iç hatası (safeExecute sayesinde nadir olur)
            aggregatedData[taskName] = {
                status: 'critical_error',
                module: taskName,
                error: 'Task completely failed to execute',
                data: null
            };
        }
    });

    return aggregatedData;
};

module.exports = {
    safeExecute,
    executeBatch
};
